# SPDX-License-Identifier: GPL-3.0-or-later
"""Plan and run a bounded cohort against one private simulated service environment."""

from concurrent.futures import ThreadPoolExecutor, wait
from hashlib import sha256
import os
from pathlib import Path
import sys
from threading import Barrier, Event
from uuid import uuid4

from .application_capacity import MAX_GUESTS, check_capacity as _check_capacity, shared_capacity
from .application_channel import ServiceChannel
from .application_guest import GuestImage, MEMORY_MIB, prepare_guest
from .application_packets import read_scheduler
from .application_run import _run_prepared
from .application_services import ServicePolicy, SharedInternet, tls_summary
from .application_storage import journal_capacity
from .config import ConfigurationError, MAX_CONFIG_BYTES, decode_json_object
from .evidence_manifest import canonical_json
from .operator_files import read_operator_file
from .run_cancellation import cancellation_signals

_GROUP = {"version", "environment", "certificate", "certificate_sha256", "machines"}
_MACHINE = {"id", "profile", "application_sha256", "broken", "delay_ms", "loss_percent", "seed"}


def _read(path: Path, size: int, label: str) -> bytes:
    return read_operator_file(path, limit=size, label=label, private=True)


def capacity_report(runs: Path | None = None) -> dict:
    sample = shared_capacity()
    if runs is not None:
        storage = journal_capacity([runs.absolute()])
        sample["journal"] = storage
        sample["estimated_max_guests"] = min(sample["estimated_max_guests"], storage["estimated_max_guests"])
    return sample


def _check_storage(guests: dict[str, GuestImage]) -> None:
    if not journal_capacity([image.runs for image in guests.values()])["fits"]:
        raise ConfigurationError("Insufficient free bytes or inodes for shared guest journals")


def _prepare(path: Path, store: Path) -> tuple[dict, dict[str, GuestImage], bytes]:
    if sys.platform != "linux" or not os.geteuid():
        raise ConfigurationError("Shared application guests require an unprivileged Linux operator")
    raw = _read(path, MAX_CONFIG_BYTES, "shared service enrollment")
    cfg = decode_json_object(raw)
    fields = _GROUP | {"netem"} if cfg.get("version") == 2 else _GROUP
    if (cfg.keys() != fields or type(cfg["version"]) is not int or cfg["version"] not in (1, 2)
            or type(cfg["machines"]) is not list or not 1 <= len(cfg["machines"]) <= MAX_GUESTS
            or type(cfg["certificate"]) is not str or not cfg["certificate"].startswith("/")):
        raise ValueError
    _check_capacity(len(cfg["machines"]))
    scheduler, module = read_scheduler(cfg["netem"]) if cfg["version"] == 2 else (None, b"")
    certificate = _read(Path(cfg["certificate"]), 8192, "public simulator certificate")
    guests = {}
    roots = [store.absolute()]
    for entry in cfg["machines"]:
        if (type(entry) is not dict or entry.keys() != _MACHINE or type(entry["profile"]) is not str
                or not entry["profile"].startswith("/")):
            raise ValueError
        policy = ServicePolicy(cfg["environment"], entry["id"], cfg["certificate_sha256"],
                               entry["delay_ms"], entry["loss_percent"], entry["seed"], entry["broken"])
        if policy.machine in guests:
            raise ValueError
        image = prepare_guest(Path(entry["profile"]), store, entry["application_sha256"],
                              service=policy, certificate=certificate, scheduler=scheduler, module=module)
        if any(image.runs.is_relative_to(root) or root.is_relative_to(image.runs)
               or image.runs.samefile(root) for root in roots):
            raise ConfigurationError("Each guest needs a separate private run root outside the store")
        roots.append(image.runs)
        guests[policy.machine] = image
    _check_storage(guests)
    manifest = {
        "version": cfg["version"], "environment": cfg["environment"], "enrollment_sha256": sha256(raw).hexdigest(),
        "guest_memory_mib": len(guests) * MEMORY_MIB,
        "machines": {name: {"plan_sha256": image.digest, "plan": decode_json_object(image.manifest)}
                     for name, image in guests.items()},
    }
    return manifest, guests, certificate


def shared_applications(path: Path, store: Path, *, key: Path | None = None, pin: str | None = None,
                        authorized: bool = False) -> dict:
    try:
        manifest, guests, certificate = _prepare(path, store)
        digest = sha256(canonical_json(manifest)).hexdigest()
        if key is None and pin is None and authorized is False:
            return {"ok": True, "execution_allowed": False, "plan_sha256": digest, "plan": manifest}
        if authorized is not True or key is None or pin != digest:
            raise ConfigurationError("Shared guest launch requires authorization and the exact reviewed group plan")
        _check_capacity(len(guests))
        _check_storage(guests)
        service = SharedInternet(tuple(image.port for image in guests.values()), certificate,
                                 _read(key, 16384, "private simulator key"))
    except ConfigurationError:
        raise
    except (ValueError, TypeError, OSError, KeyError, StopIteration, RecursionError) as exc:
        raise ConfigurationError("Invalid shared service enrollment, host capacity or TLS material") from exc

    session = uuid4().hex
    admission = Barrier(len(guests))
    ready = Event()
    submitted = False
    with cancellation_signals() as cancel, ThreadPoolExecutor(max_workers=len(guests)) as workers:
        def run(name: str, image: GuestImage) -> dict:
            ready.wait()
            if not submitted or cancel.is_set():
                admission.abort()
                return {"ok": False, "outcome": "cancelled", "cleanup": "not-started"}
            channel = None
            try:
                channel = ServiceChannel(service.ports[name], admission, session, digest)
                result = _run_prepared(image, store, cancel, channel)
                attempts = channel.port.attempts
                return {**result, "service_complete": channel.complete, "attempts": attempts,
                        **tls_summary({"attempts": attempts, "tls_starts": channel.tls_starts})}
            except (ValueError, OSError, RuntimeError):
                return {"ok": False, "outcome": "unresolved", "cleanup": "unconfirmed"}
            finally:
                if channel is None or not channel.admitted:
                    admission.abort()

        # submit() can enqueue work before thread creation fails. Even a worker
        # whose future was never returned must leave the run root untouched.
        try:
            jobs = {name: workers.submit(run, name, image) for name, image in guests.items()}
            submitted = True
        except (OSError, RuntimeError, MemoryError) as exc:
            raise ConfigurationError("Could not start all shared guest workers") from exc
        finally:
            ready.set()
        pending = set(jobs.values())
        while pending:
            if cancel.is_set():
                admission.abort()
                break
            _, pending = wait(pending, timeout=0.2)
        results = {name: future.result() for name, future in jobs.items()}
    return {
        "ok": all(result["ok"] for result in results.values()), "session": session,
        "plan_sha256": digest, "environment": manifest["environment"], "machines": results,
    }
