# SPDX-License-Identifier: GPL-3.0-or-later

import json
import subprocess
import unittest
from datetime import datetime
from hashlib import sha256
from unittest.mock import Mock
from xml.etree import ElementTree as ET

from chameleon.virtualization import LabBinding, PausedPreflight, PreflightError, StaticPreflight


DOMAIN_UUID = "12345678-1234-4234-8234-123456789abc"
DISK_PATH = "/var/lib/chameleon/lab/analysis.qcow2"
SNAPSHOT_NAME = "blackout-clean-v1"
CURRENT_NAME = SNAPSHOT_NAME.encode("ascii")
DOMAIN_XML = f"""<domain type='kvm'>
  <name>chameleon-analysis</name>
  <uuid>{DOMAIN_UUID}</uuid>
  <memory unit='KiB'>3145728</memory>
  <currentMemory unit='KiB'>3145728</currentMemory>
  <vcpu placement='static'>2</vcpu>
  <os>
    <type arch='x86_64' machine='pc-q35-8.2'>hvm</type>
    <boot dev='hd'/>
  </os>
  <features><acpi/><apic/><vmport state='off'/></features>
  <cpu mode='host-passthrough' check='none' migratable='on'/>
  <clock offset='utc'><timer name='rtc' tickpolicy='catchup'/></clock>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>destroy</on_reboot>
  <on_crash>destroy</on_crash>
  <pm><suspend-to-mem enabled='no'/><suspend-to-disk enabled='no'/></pm>
  <devices>
    <emulator>/usr/bin/qemu-system-x86_64</emulator>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' cache='none'/>
      <source file='{DISK_PATH}'/>
      <target dev='vda' bus='virtio'/>
      <address type='pci' domain='0x0000' bus='0x01' slot='0x00' function='0x0'/>
    </disk>
    <controller type='usb' index='0' model='none'/>
    <controller type='pci' index='0' model='pcie-root'/>
    <controller type='pci' index='1' model='pcie-root-port'>
      <model name='pcie-root-port'/>
      <target chassis='1' port='0x10'/>
      <address type='pci' domain='0x0000' bus='0x00' slot='0x02' function='0x0'/>
    </controller>
    <controller type='sata' index='0'/>
    <input type='mouse' bus='ps2'/>
    <input type='keyboard' bus='ps2'/>
    <audio id='1' type='none'/>
    <watchdog model='itco' action='poweroff'/>
    <memballoon model='none'/>
  </devices>
</domain>
""".encode()
SNAPSHOT_XML = (
    f"<domainsnapshot><name>{SNAPSHOT_NAME}</name><state>shutoff</state>"
    "<creationTime>1782828000</creationTime><memory snapshot='no'/>"
    "<disks><disk name='vda' snapshot='internal'/></disks>"
).encode() + DOMAIN_XML + b"</domainsnapshot>\n"
DOMAIN_INFO = f"""Id:             -
Name:           chameleon-analysis
UUID:           {DOMAIN_UUID}
OS Type:        hvm
State:          shut off
CPU(s):         2
Max memory:     3145728 KiB
Used memory:    3145728 KiB
Persistent:     yes
Autostart:      disable
Managed save:   no
Security model: apparmor
Security DOI:   0
""".encode()


def binding_data(domain=DOMAIN_XML, snapshot=SNAPSHOT_XML):
    return {
        "domain_uuid": DOMAIN_UUID,
        "snapshot_name": SNAPSHOT_NAME,
        "disk_path": DISK_PATH,
        "domain_xml_sha256": sha256(domain).hexdigest(),
        "snapshot_xml_sha256": sha256(snapshot).hexdigest(),
    }


def check(domain=DOMAIN_XML, snapshot=SNAPSHOT_XML, first=DOMAIN_INFO, last=DOMAIN_INFO):
    runner = Mock(side_effect=[CURRENT_NAME, first, domain, snapshot, last, CURRENT_NAME])
    return StaticPreflight(runner).check(LabBinding.from_mapping(binding_data(domain, snapshot)))


PAUSED_INFO = DOMAIN_INFO.replace(b"Id:             -", b"Id:             7").replace(b"shut off", b"paused")
PAUSED_REASON = b"paused (user)\n"


def active_domain(inactive=DOMAIN_XML, *, domain_id="7"):
    # Synthetic QEMU libvirt active dump with generated-only fields observed
    # in upstream formatters and aliases. This is not a live lab capture.
    domain = ET.fromstring(inactive)
    domain.set("id", domain_id)
    resource = ET.SubElement(domain, "resource")
    ET.SubElement(resource, "partition").text = "/machine"
    disk = domain.find("devices/disk")
    disk.find("source").set("index", "1")
    backing = disk.find("backingStore")
    if backing is None:
        ET.SubElement(disk, "backingStore")
    ET.SubElement(disk, "alias", name="virtio-disk0")
    for model, index, name in (("pci", "0", "pcie.0"), ("pci", "1", "pci.1"), ("sata", "0", "ide")):
        controller = domain.find(f"devices/controller[@type='{model}'][@index='{index}']")
        ET.SubElement(controller, "alias", name=name)
    for index, device in enumerate(domain.findall("devices/input")):
        ET.SubElement(device, "alias", name=f"input{index}")
    ET.SubElement(domain.find("devices/watchdog"), "alias", name="watchdog0")
    for model, value in (("apparmor", f"libvirt-{DOMAIN_UUID}"), ("dac", "+107:+107")):
        entry = domain.find(f"seclabel[@model='{model}']")
        if entry is None:
            entry = ET.SubElement(domain, "seclabel", type="dynamic", model=model, relabel="yes")
        ET.SubElement(entry, "label").text = value
        ET.SubElement(entry, "imagelabel").text = value
    return ET.tostring(domain, encoding="utf-8")


ACTIVE_XML = active_domain()


def paused_check(
    *, active=ACTIVE_XML, inactive=DOMAIN_XML, snapshot=SNAPSHOT_XML, first=PAUSED_INFO,
    first_reason=PAUSED_REASON, last_reason=PAUSED_REASON, last=PAUSED_INFO,
    binding=None,
):
    binding = binding or LabBinding.from_mapping(binding_data())
    runner = Mock(side_effect=[CURRENT_NAME, first, first_reason, inactive, snapshot, active, last_reason, last, CURRENT_NAME])
    return PausedPreflight(runner).check(binding), runner


class PreflightTests(unittest.TestCase):
    def test_pinned_configuration_returns_static_receipt_using_only_scoped_queries(self):
        data = binding_data()
        runner = Mock(side_effect=[CURRENT_NAME, DOMAIN_INFO, DOMAIN_XML, SNAPSHOT_XML, DOMAIN_INFO, CURRENT_NAME + b"\n"])
        receipt = StaticPreflight(runner).check(LabBinding.from_mapping(data)).to_dict()
        self.assertEqual(json.loads(json.dumps(receipt)), receipt)
        for key, value in data.items():
            self.assertEqual(receipt[key], value)
        self.assertEqual(receipt["scope"], "static-blackout")
        self.assertIs(receipt["live_containment_verified"], False)
        self.assertEqual(datetime.fromisoformat(receipt["checked_at_utc"]).utcoffset().total_seconds(), 0)

        prefix = (
            "/usr/bin/virsh", "--connect", "qemu:///system", "--readonly",
            "--no-pkttyagent", "--quiet",
        )
        domain = ("--domain", DOMAIN_UUID)
        self.assertEqual(
            [call.args[0] for call in runner.call_args_list],
            [
                (*prefix, "snapshot-current", *domain, "--name"),
                (*prefix, "dominfo", *domain),
                (*prefix, "dumpxml", *domain, "--inactive"),
                (*prefix, "snapshot-dumpxml", *domain, "--snapshotname", SNAPSHOT_NAME),
                (*prefix, "dominfo", *domain),
                (*prefix, "snapshot-current", *domain, "--name"),
            ],
        )

    def test_snapshot_marker_must_match_before_and_after_static_and_paused_observations(self):
        binding = LabBinding.from_mapping(binding_data())
        for mode, replies in (
            (StaticPreflight, [DOMAIN_INFO, DOMAIN_XML, SNAPSHOT_XML, DOMAIN_INFO]),
            (PausedPreflight, [PAUSED_INFO, PAUSED_REASON, DOMAIN_XML, SNAPSHOT_XML, ACTIVE_XML, PAUSED_REASON, PAUSED_INFO]),
        ):
            for invalid in (b"other", CURRENT_NAME + b"\n\n", CURRENT_NAME + b"\x00", b"", None):
                for preceding in ([], [CURRENT_NAME, *replies]):
                    with self.subTest(mode=mode.__name__, invalid=invalid, late=bool(preceding)):
                        runner = Mock(side_effect=[*preceding, invalid])
                        with self.assertRaisesRegex(PreflightError, "current"):
                            mode(runner).check(binding)
                        self.assertEqual(runner.call_count, 1 + len(preceding))

    def test_lab_binding_rejects_custom_command_uri_noncanonical_ids_and_paths(self):
        for field, value in (
            ("uri", "qemu+ssh://remote/system"),
            ("command", "start"),
            ("domain_uuid", DOMAIN_UUID.upper()),
            ("domain_uuid", "00000000-0000-0000-0000-000000000000"),
            ("domain_uuid", None),
            ("snapshot_name", "--current"),
            ("snapshot_name", "snap;start"),
            ("disk_path", "relative.qcow2"),
            ("disk_path", "/lab//image.qcow2"),
            ("disk_path", "/lab/../image.qcow2"),
            ("disk_path", "/lab/image.qcow2\n"),
            ("disk_path", "//lab/image.qcow2"),
            ("domain_xml_sha256", "A" * 64),
            ("snapshot_xml_sha256", "0" * 63),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(PreflightError):
                LabBinding.from_mapping(binding_data() | {field: value})
        data = binding_data()
        del data["domain_uuid"]
        with self.assertRaises(PreflightError):
            LabBinding.from_mapping(data)

    def test_binding_digest_is_canonical_and_covers_every_bound_field(self):
        data = binding_data()
        binding = LabBinding.from_mapping(data)
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
        self.assertEqual(binding.sha256, sha256(canonical.encode("utf-8")).hexdigest())
        self.assertEqual(binding.sha256, LabBinding.from_mapping(dict(reversed(data.items()))).sha256)
        for field, value in (
            ("domain_uuid", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
            ("snapshot_name", "blackout-clean-v2"),
            ("disk_path", "/lab/other.qcow2"),
            ("domain_xml_sha256", "1" * 64),
            ("snapshot_xml_sha256", "2" * 64),
        ):
            with self.subTest(field=field):
                self.assertNotEqual(binding.sha256, LabBinding.from_mapping(data | {field: value}).sha256)

    def test_rejects_unknown_unsafe_or_duplicate_domain_state(self):
        for old, new in (
            (b"Id:             -", b"Id:             7"),
            (b"State:          shut off", b"State:          running"),
            (b"Persistent:     yes", b"Persistent:     no"),
            (b"Autostart:      disable", b"Autostart:      enable"),
            (b"Autostart:      disable", b"Autostart:      disable\nAutostart Once: enable"),
            (b"Managed save:   no", b"Managed save:   yes"),
            (b"Managed save:   no", b"Managed save:   unknown"),
            (b"Managed save:   no", b""),
            (b"Autostart:      disable", b"Autostart: disable\nAutostart: disable"),
            (DOMAIN_UUID.encode(), b"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
        ):
            with self.subTest(new=new), self.assertRaises(PreflightError):
                check(first=DOMAIN_INFO.replace(old, new))

    def test_rechecks_state_and_name_after_reading_both_xml_documents(self):
        with self.assertRaisesRegex(PreflightError, "State"):
            check(last=DOMAIN_INFO.replace(b"shut off", b"running"))
        with self.assertRaisesRegex(PreflightError, "name changed"):
            check(last=DOMAIN_INFO.replace(b"chameleon-analysis", b"other-name"))

    def test_rejects_byte_level_domain_and_snapshot_drift(self):
        for domain, snapshot, source in (
            (DOMAIN_XML + b"\n", SNAPSHOT_XML, "domain"),
            (DOMAIN_XML, SNAPSHOT_XML + b"\n", "snapshot"),
        ):
            runner = Mock(side_effect=[CURRENT_NAME, DOMAIN_INFO, domain, snapshot])
            with self.subTest(source=source), self.assertRaisesRegex(PreflightError, f"{source} XML differs"):
                StaticPreflight(runner).check(LabBinding.from_mapping(binding_data()))

    def test_rejects_unsafe_device_or_host_boundary_even_if_digest_matches(self):
        for element in (
            b"<interface type='network'><source network='default'/></interface>",
            b"<interface type='user'/>",
            b"<channel type='unix'/>",
            b"<serial type='file'><source path='/tmp/serial.log'/></serial>",
            b"<console type='pty'/>",
            b"<filesystem type='mount'/>",
            b"<vsock model='virtio'/>",
            b"<hostdev mode='subsystem' type='pci'/>",
            b"<graphics type='vnc'/>",
            b"<controller type='usb' index='0' model='qemu-xhci'/>",
            b"<disk type='network' device='disk'/>",
            b"<video><model type='virtio'/></video>",
            b"<audio type='spice'/>",
        ):
            with self.subTest(element=element), self.assertRaises(PreflightError):
                check(domain=DOMAIN_XML.replace(b"<devices>", b"<devices>" + element))

    def test_rejects_invalid_boot_disk_resources_and_root_extensions(self):
        for old, new in (
            (b"device='disk'", b"device='cdrom'"),
            (b"type='qcow2'", b"type='raw'"),
            (b"cache='none'", b"cache='unsafe'"),
            (DISK_PATH.encode(), b"/path/to/unbound.qcow2"),
            (b"<target dev='vda' bus='virtio'/>", b"<target dev='vdb' bus='scsi'/>"),
            (b"<target dev='vda' bus='virtio'/>", b"<backingStore type='network'/><target dev='vda' bus='virtio'/>"),
            (b"<boot dev='hd'/>", b"<boot dev='network'/>"),
            (b"<boot dev='hd'/>", b"<boot dev='hd'/><loader>/tmp/loader</loader>"),
            (b"<boot dev='hd'/>", b"<boot dev='hd'/><kernel>/tmp/kernel</kernel>"),
            (b"<on_reboot>destroy", b"<on_reboot>restart"),
            (b"<watchdog model='itco' action='poweroff'/>", b""),
            (b"<watchdog model='itco' action='poweroff'/>", b"<watchdog model='itco'/>"),
            (b"<watchdog model='itco' action='poweroff'/>", b"<watchdog model='itco' action='reset'/>"),
            (b"<watchdog model='itco' action='poweroff'/>", b"<watchdog model='i6300esb' action='poweroff'/>"),
            (b"suspend-to-mem enabled='no'", b"suspend-to-mem enabled='yes'"),
            (b"3145728", b"4194304"),
            (b"placement='static'>2", b"placement='static'>4"),
            (b"</domain>", b"<qemu:commandline xmlns:qemu='urn:qemu'/></domain>"),
            (b"</domain>", b"<seclabel type='none'/></domain>"),
        ):
            with self.subTest(new=new), self.assertRaises(PreflightError):
                check(domain=DOMAIN_XML.replace(old, new))

    def test_rejects_incomplete_external_or_active_snapshot_metadata(self):
        for old, new in (
            (b"<state>shutoff", b"<state>running"),
            (b"<memory snapshot='no'/>", b"<memory snapshot='internal'/>"),
            (b"<disk name='vda' snapshot='internal'/>", b"<disk name='vda' snapshot='external'/>"),
            (b"<disk name='vda' snapshot='internal'/>", b"<disk name='vdb' snapshot='internal'/>"),
            (b"<creationTime>", b"<revertDisks/><creationTime>"),
            (SNAPSHOT_NAME.encode(), b"other-snapshot"),
            (DOMAIN_XML, f"<domain><uuid>{DOMAIN_UUID}</uuid></domain>".encode()),
            (b"<devices>", b"<devices><interface type='user'/>"),
        ):
            with self.subTest(new=new), self.assertRaises(PreflightError):
                check(snapshot=SNAPSHOT_XML.replace(old, new))

    def test_repinned_snapshot_requires_the_same_domain_in_idle_and_paused_checks(self):
        for original, replacement in (
            (b"placement='static'>2", b"placement='static'>1"),
            (b"pc-q35-8.2", b"pc-q35-8.1"),
            (b"port='0x10'", b"port='0x11'"),
        ):
            with self.subTest(replacement=replacement):
                snapshot = SNAPSHOT_XML.replace(original, replacement)
                binding = LabBinding.from_mapping(binding_data(snapshot=snapshot))
                with self.assertRaisesRegex(PreflightError, "snapshot domain differs"):
                    check(snapshot=snapshot)
                with self.assertRaisesRegex(PreflightError, "snapshot domain differs"):
                    paused_check(binding=binding, snapshot=snapshot)

    def test_snapshot_domain_can_use_different_indentation_and_attribute_order(self):
        snapshot = SNAPSHOT_XML.replace(b"  <devices>", b"\n       <devices>").replace(
            b"type='file' device='disk'", b"device='disk' type='file'",
        )
        self.assertNotEqual(snapshot, SNAPSHOT_XML)
        self.assertEqual(check(snapshot=snapshot).snapshot_xml_sha256, sha256(snapshot).hexdigest())

    def test_snapshot_parent_is_pinned_lineage_metadata_only(self):
        snapshot = SNAPSHOT_XML.replace(b"<disks>", b"<parent><name>prior-baseline</name></parent><disks>")
        self.assertEqual(check(snapshot=snapshot).snapshot_xml_sha256, sha256(snapshot).hexdigest())
        binding = LabBinding.from_mapping(binding_data(snapshot=snapshot))
        receipt, runner = paused_check(snapshot=snapshot, binding=binding)
        self.assertEqual(receipt.snapshot_name, SNAPSHOT_NAME)
        selected = [call.args[0][-2:] for call in runner.call_args_list if "snapshot-dumpxml" in call.args[0]]
        self.assertEqual(selected, [("--snapshotname", SNAPSHOT_NAME)])

        for parent in (
            b"<parent/>",
            b"<parent><name>../other</name></parent>",
            b"<parent><name> prior </name></parent>",
            b"<parent><name>--current</name></parent>",
            f"<parent><name>{SNAPSHOT_NAME}</name></parent>".encode(),
            b"<parent><name>prior</name><path>/other.qcow2</path></parent>",
            b"<parent><name>prior</name><name>second</name></parent>",
        ):
            with self.subTest(parent=parent), self.assertRaises(PreflightError):
                check(snapshot=SNAPSHOT_XML.replace(b"<disks>", parent + b"<disks>"))

    def test_rejects_malformed_or_declaration_xml_and_output_over_limit(self):
        for domain in (
            b"<domain invalid>",
            b"<!DOCTYPE domain [<!ENTITY d 'unexpected'>]>" + DOMAIN_XML,
            b"<?untrusted instruction?>" + DOMAIN_XML,
            DOMAIN_XML.decode().encode("utf-16"),
            DOMAIN_XML + b" " * (256 * 1024),
        ):
            with self.subTest(sample=domain[:64]), self.assertRaises(PreflightError):
                check(domain=domain)

    def test_converts_command_failure_to_error_without_leaking_raw_process_output(self):
        binding = LabBinding.from_mapping(binding_data())
        for error in (
            FileNotFoundError("hidden-path"),
            subprocess.TimeoutExpired("secret-command", 10),
            subprocess.CalledProcessError(1, "secret-command", stderr=b"private-libvirt-output"),
        ):
            with self.subTest(error=type(error)):
                with self.assertRaises(PreflightError) as raised:
                    StaticPreflight(Mock(side_effect=[CURRENT_NAME, error])).check(binding)
                self.assertEqual(str(raised.exception), "Could not complete the read-only virsh dominfo query.")


class PausedPreflightTests(unittest.TestCase):
    def test_reads_matching_paused_domain_and_returns_only_a_limited_receipt(self):
        receipt, runner = paused_check()
        result = receipt.to_dict()
        self.assertEqual(result["domain_uuid"], DOMAIN_UUID)
        self.assertEqual(result["snapshot_name"], SNAPSHOT_NAME)
        self.assertEqual(result["disk_path"], DISK_PATH)
        self.assertEqual(result["active_domain_id"], 7)
        self.assertEqual(result["active_xml_sha256"], sha256(ACTIVE_XML).hexdigest())
        self.assertEqual(result["domain_xml_sha256"], sha256(DOMAIN_XML).hexdigest())
        self.assertEqual(result["snapshot_xml_sha256"], sha256(SNAPSHOT_XML).hexdigest())
        self.assertEqual(result["lab_binding_sha256"], LabBinding.from_mapping(binding_data()).sha256)
        self.assertEqual(result["scope"], "paused-blackout-domain")
        self.assertEqual(result["pause_reason"], "user")
        self.assertIs(result["live_containment_verified"], False)
        self.assertEqual(datetime.fromisoformat(result["checked_at_utc"]).utcoffset().total_seconds(), 0)

        prefix = (
            "/usr/bin/virsh", "--connect", "qemu:///system", "--readonly",
            "--no-pkttyagent", "--quiet",
        )
        dom = ("--domain", DOMAIN_UUID)
        info = (*prefix, "dominfo", *dom)
        reason = (*prefix, "domstate", *dom, "--reason")
        current = (*prefix, "snapshot-current", *dom, "--name")
        self.assertEqual(
            [call.args[0] for call in runner.call_args_list],
            [
                current, info, reason,
                (*prefix, "dumpxml", *dom, "--inactive"),
                (*prefix, "snapshot-dumpxml", *dom, "--snapshotname", SNAPSHOT_NAME),
                (*prefix, "dumpxml", *dom),
                reason, info, current,
            ],
        )

    def test_accepts_valid_generated_labels_for_pinned_explicit_dynamic_label_policy(self):
        declaration = b"<seclabel type='dynamic' model='apparmor' relabel='yes'/>"
        inactive = DOMAIN_XML.replace(b"</domain>", declaration + b"</domain>")
        active = active_domain(inactive)
        snapshot = SNAPSHOT_XML.replace(DOMAIN_XML, inactive)
        binding = LabBinding.from_mapping(binding_data(inactive, snapshot))
        result, _ = paused_check(active=active, inactive=inactive, snapshot=snapshot, binding=binding)
        self.assertFalse(result.live_containment_verified)

    def test_rejects_absent_changed_or_unsafe_pause_state(self):
        for fields in (
            {"first": DOMAIN_INFO},
            {"first": PAUSED_INFO.replace(b"paused", b"running")},
            {"first": PAUSED_INFO.replace(b"Id:             7", b"Id:             0")},
            {"first": PAUSED_INFO.replace(b"Id:             7", b"Id:             07")},
            {"first": PAUSED_INFO.replace(b"Id:             7", b"Id:             2147483648")},
            {"first": PAUSED_INFO.replace(DOMAIN_UUID.encode(), b"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")},
            {"first": PAUSED_INFO + b"Messages: tainted: running with root privileges\n"},
            {"first_reason": b"paused (starting up)\n"},
            {"first_reason": b"paused (from snapshot)\n"},
            {"last_reason": b"paused (I/O error)\n"},
            {"last_reason": b"running (booted)\n"},
            {"last": PAUSED_INFO.replace(b"Id:             7", b"Id:             8")},
            {"last": PAUSED_INFO.replace(b"chameleon-analysis", b"other-name")},
            {"last": PAUSED_INFO.replace(b"Autostart:      disable", b"Autostart:      enable")},
            {"last": PAUSED_INFO.replace(b"Managed save:   no", b"Managed save:   yes")},
            {"last": PAUSED_INFO.replace(b"Persistent:     yes", b"Persistent:     no")},
        ):
            with self.subTest(fields=fields), self.assertRaises(PreflightError):
                paused_check(**fields)

    def test_rejects_pinned_inactive_or_snapshot_drift(self):
        with self.assertRaisesRegex(PreflightError, "domain XML differs"):
            paused_check(inactive=DOMAIN_XML + b"\n")
        with self.assertRaisesRegex(PreflightError, "snapshot XML differs"):
            paused_check(snapshot=SNAPSHOT_XML + b"\n")

        unsafe = SNAPSHOT_XML.replace(b"<state>shutoff", b"<state>running")
        with self.assertRaisesRegex(PreflightError, "powered-off internal"):
            paused_check(snapshot=unsafe, binding=LabBinding.from_mapping(binding_data(snapshot=unsafe)))

    def test_rejects_active_xml_cross_boundary_devices_and_unknown_attributes(self):
        for element in (
            b"<interface type='network'><source network='default'/></interface>",
            b"<channel type='unix'/>",
            b"<serial type='file'><source path='/tmp/serial.log'/></serial>",
            b"<filesystem type='mount'/>",
            b"<vsock model='virtio'/>",
            b"<hostdev mode='subsystem' type='pci'/>",
            b"<graphics type='vnc'/>",
        ):
            with self.subTest(element=element), self.assertRaises(PreflightError):
                paused_check(active=ACTIVE_XML.replace(b"<devices>", b"<devices>" + element))
        for before, after in (
            (b'<domain type="kvm" id="7">', b'<domain type="kvm" id="7" unknown="yes">'),
            (b'</domain>', b'<qemu:commandline xmlns:qemu="urn:qemu"/></domain>'),
            (b'<backingStore />', b'<backingStore type="file"><source file="/other.qcow2"/></backingStore>'),
            (b'<backingStore />', b'<backingStore><source protocol="rbd"/></backingStore>'),
            (b'<backingStore />', b''),
            (b'<backingStore />', b'<backingStore /><backingStore />'),
        ):
            with self.subTest(after=after), self.assertRaises(PreflightError):
                paused_check(active=ACTIVE_XML.replace(before, after))

    def test_rejects_active_identity_settings_and_metadata_drift(self):
        for before, after in (
            (b'id="7"', b'id="8"'),
            (b' id="7"', b''),
            (b'type="kvm"', b'type="qemu"'),
            (f"<uuid>{DOMAIN_UUID}".encode(), b"<uuid>aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
            (b"<name>chameleon-analysis", b"<name>unreviewed"),
            (DISK_PATH.encode(), b"/different.qcow2"),
            (b"3145728", b"3096576"),
            (b"<on_crash>destroy", b"<on_crash>restart"),
            (b'index="1"', b'index="-1"'),
            (b"/machine", b"/machine/unrelated"),
            (b"virtio-disk0", b"user-custom-alias"),
            (b"watchdog0", b"watchdog1"),
            (b'<watchdog model="itco" action="poweroff">', b'<watchdog model="itco" action="reset">'),
            (b"pcie.0", b"pci.0"),
            (f"libvirt-{DOMAIN_UUID}".encode(), b"unconfined"),
            (b"+107:+107", b"+0:+0"),
            (b"<imagelabel>+107:+107</imagelabel>", b""),
            (b'<seclabel type="dynamic" model="dac" relabel="yes">',
             b'<seclabel type="dynamic" model="dac" relabel="no">'),
        ):
            with self.subTest(after=after), self.assertRaises(PreflightError):
                paused_check(active=ACTIVE_XML.replace(before, after, 1))

    def test_rejects_malformed_and_oversized_unpinned_active_xml(self):
        for data in (
            b"<domain invalid>",
            b"<!DOCTYPE domain [<!ENTITY injected SYSTEM 'file:///private'>]>" + ACTIVE_XML,
            ACTIVE_XML + b" " * (256 * 1024),
        ):
            with self.subTest(data=data[:50]), self.assertRaises(PreflightError):
                paused_check(active=data)

    def test_rejects_consistent_but_unsafe_generated_security_labels(self):
        with self.assertRaisesRegex(PreflightError, "non-root identity"):
            paused_check(active=ACTIVE_XML.replace(b"+107:+107", b"+0:+0"))
        profile = f"libvirt-{DOMAIN_UUID}".encode()
        with self.assertRaisesRegex(PreflightError, "AppArmor label"):
            paused_check(active=ACTIVE_XML.replace(profile, b" " + profile + b" "))
