# SPDX-License-Identifier: GPL-3.0-or-later

import json
import subprocess
import unittest
from datetime import datetime
from hashlib import sha256
from unittest.mock import Mock

from chameleon.virtualization import LabBinding, PreflightError, StaticPreflight


DOMAIN_UUID = "12345678-1234-4234-8234-123456789abc"
DISK_PATH = "/var/lib/chameleon/lab/analysis.qcow2"
SNAPSHOT_NAME = "blackout-clean-v1"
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
    runner = Mock(side_effect=[first, domain, snapshot, last])
    return StaticPreflight(runner).check(LabBinding.from_mapping(binding_data(domain, snapshot)))


class PreflightTests(unittest.TestCase):
    def test_pinned_configuration_returns_static_receipt_using_only_scoped_queries(self):
        data = binding_data()
        runner = Mock(side_effect=[DOMAIN_INFO, DOMAIN_XML, SNAPSHOT_XML, DOMAIN_INFO])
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
                (*prefix, "dominfo", *domain),
                (*prefix, "dumpxml", *domain, "--inactive"),
                (*prefix, "snapshot-dumpxml", *domain, "--snapshotname", SNAPSHOT_NAME),
                (*prefix, "dominfo", *domain),
            ],
        )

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
            runner = Mock(side_effect=[DOMAIN_INFO, domain, snapshot])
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
            (b"<disks>", b"<parent><name>other</name></parent><disks>"),
            (b"<creationTime>", b"<revertDisks/><creationTime>"),
            (SNAPSHOT_NAME.encode(), b"other-snapshot"),
            (DOMAIN_XML, f"<domain><uuid>{DOMAIN_UUID}</uuid></domain>".encode()),
            (b"<devices>", b"<devices><interface type='user'/>"),
        ):
            with self.subTest(new=new), self.assertRaises(PreflightError):
                check(snapshot=SNAPSHOT_XML.replace(old, new))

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
                    StaticPreflight(Mock(side_effect=error)).check(binding)
                self.assertEqual(str(raised.exception), "Could not complete the read-only virsh dominfo query.")
