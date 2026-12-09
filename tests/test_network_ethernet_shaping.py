# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from threading import Event
from unittest.mock import Mock, call, patch

from chameleon.network_attribution import NetworkAttachment
from chameleon.network_ethernet import EthernetPort
from chameleon.network_ethernet_shaping import EthernetEgressShaper, ImpairmentObservation, SimulatedPacketLoss
from chameleon.network_policy import NetworkImpairment


_FRAME = bytes.fromhex("0200000000010200000000020800") + bytes(46)


def _port(instance: str, machine: str, generation: str) -> EthernetPort:
    attachment = NetworkAttachment(machine, "segment", "broker", instance, machine, generation)
    return EthernetPort(instance, attachment, bytes.fromhex("020000000001"), bytes.fromhex("020000000002"))


class _Clock:
    def __init__(self):
        self.nanoseconds = 10_000_000_000

    def monotonic(self):
        return self.nanoseconds / 1_000_000_000

    def wait(self, seconds):
        self.nanoseconds += round(seconds * 1_000_000_000)
        return False


class EthernetEgressShapingTests(unittest.TestCase):
    def setUp(self):
        self.first = _port("instance-one", "receiver-a", "process-one")
        self.second = _port("instance-one", "receiver-b", "process-two")
        self.revoked = Event()
        self.write = Mock()
        self.clock = _Clock()
        self.enterContext(patch("chameleon.network_ethernet_shaping.monotonic", self.clock.monotonic))
        self.enterContext(patch("chameleon.network_ethernet_shaping.monotonic_ns", lambda: self.clock.nanoseconds))
        self.wait = self.enterContext(patch.object(self.revoked, "wait", side_effect=self.clock.wait))

    def _transmit(self, shaper, egress=None, *, deadline=15):
        return shaper.transmit(egress or self.first, _FRAME, deadline=deadline, revoked=self.revoked, write=self.write)

    def _transmission_observation(self, shaper, egress):
        try:
            return self._transmit(shaper, egress)
        except SimulatedPacketLoss as exc:
            return exc.observation

    def test_fixed_seed_stream_replays_independent_of_other_ports_and_attachment_generation(self):
        profile = NetworkImpairment(0, 37, 16384)
        original = EthernetEgressShaper("job-a", profile)
        replay = EthernetEgressShaper("job-a", profile)
        different_machine = EthernetEgressShaper("job-b", profile)
        different_seed = EthernetEgressShaper("job-a", NetworkImpairment(0, 37, 16385))
        replay_port = _port("instance-two", "receiver-a", "process-three")
        expected = ("WWWLWWWWWLWW", "WWWLWWWWWLWW", "LWLWWLWWWWWL", "LWLLLLLWWLWW")
        observed = [[], [], [], []]
        for index in range(1, 13):
            outputs = (
                self._transmission_observation(original, self.first if index % 2 else self.second),
                self._transmission_observation(replay, replay_port),
                self._transmission_observation(different_machine, self.first),
                self._transmission_observation(different_seed, self.first),
            )
            for sequence, observation in zip(observed, outputs, strict=True):
                sequence.append("L" if observation.outcome == "loss" else "W")
                self.assertEqual(observation.attempt, index)
                self.assertEqual(observation.frame, _FRAME)
        self.assertEqual(tuple("".join(sequence) for sequence in observed), expected)
        self.assertEqual(self.write.call_count, sum(sequence.count("W") for sequence in expected))
        self.wait.assert_not_called()

    def test_full_loss_reports_exact_frames_without_delaying_or_writing(self):
        profile = NetworkImpairment(2000, 100, 1)
        shaper = EthernetEgressShaper("job-a", profile)
        for attempt, egress in enumerate((self.first, self.second), 1):
            with self.assertRaises(SimulatedPacketLoss) as dropped:
                self._transmit(shaper, egress)
            self.assertEqual(dropped.exception.observation, ImpairmentObservation(
                profile, attempt, egress, _FRAME, "loss", 0,
            ))
        self.wait.assert_not_called()
        self.write.assert_not_called()

    def test_delay_measures_residence_before_write_and_preserves_deadline(self):
        profile = NetworkImpairment(150, 0, None)
        shaper = EthernetEgressShaper("job-a", profile)
        arrival = self.clock.nanoseconds

        def slower_writer(egress, frame, deadline):
            self.assertEqual(self.clock.nanoseconds - arrival, 150_000_000)
            self.clock.nanoseconds += 200_000_000

        self.write.side_effect = slower_writer
        receipt = self._transmit(shaper, self.second)
        self.wait.assert_called_once_with(0.15)
        self.write.assert_called_once_with(self.second, _FRAME, 15)
        self.assertEqual(receipt, ImpairmentObservation(profile, 1, self.second, _FRAME, "written", 150_000_000))

    def test_deadline_and_revocation_refuse_or_interrupt_without_writing(self):
        shaper = EthernetEgressShaper("job-a", NetworkImpairment(200, 0, None))
        with self.assertRaises(TimeoutError):
            self._transmit(shaper, deadline=10)
        self.revoked.set()
        with self.assertRaises(InterruptedError):
            self._transmit(shaper)
        self.wait.assert_not_called()
        self.revoked.clear()

        with self.assertRaises(TimeoutError):
            self._transmit(shaper, deadline=10.125)
        self.wait.assert_called_once_with(0.125)

        def revoke_before_ready(seconds):
            self.revoked.set()
            return True

        self.wait.side_effect = revoke_before_ready
        with self.assertRaises(InterruptedError):
            self._transmit(shaper)
        self.write.assert_not_called()

        self.revoked.clear()
        self.wait.side_effect = self.clock.wait
        self.assertEqual(self._transmit(shaper).attempt, 3)

    def test_writer_failure_propagates_without_a_written_or_loss_receipt(self):
        shaper = EthernetEgressShaper("job-a", NetworkImpairment(1, 0, None))
        failure = BrokenPipeError("scripted writer failed")
        self.write.side_effect = failure
        with self.assertRaises(BrokenPipeError) as raised:
            self._transmit(shaper)
        self.assertIs(raised.exception, failure)

        self.write.side_effect = None
        self.assertEqual(self._transmit(shaper).attempt, 2)
        self.assertEqual(self.write.call_args_list, [call(self.first, _FRAME, 15)] * 2)

    def test_rejects_invalid_profiles_and_frame_arguments_without_consuming_attempts(self):
        for profile in (
            NetworkImpairment(0, 0, None), NetworkImpairment(-1, 1, 1), NetworkImpairment(2001, 0, None),
            NetworkImpairment(True, 0, None), NetworkImpairment(1, True, 1), NetworkImpairment(1, 101, 1),
            NetworkImpairment(1, 1, None), NetworkImpairment(1, 0, 1), NetworkImpairment(1, 1, 0),
            NetworkImpairment(1, 1, 2**32), NetworkImpairment(1, 1, True),
        ):
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                EthernetEgressShaper("job-a", profile)
        with self.assertRaises(ValueError):
            EthernetEgressShaper("Job A", NetworkImpairment(1, 0, None))

        shaper = EthernetEgressShaper("job-a", NetworkImpairment(1, 0, None))
        arguments = {"egress": self.first, "frame": _FRAME, "deadline": 15, "revoked": self.revoked, "write": self.write}
        for field, values in (
            ("frame", (b"", bytearray(_FRAME), bytes(1515))), ("egress", (self.first.attachment,)),
            ("deadline", (True, float("nan"), float("inf"), 311)), ("revoked", (None,)), ("write", (None,)),
        ):
            for bad in values:
                with self.subTest(field=field), self.assertRaises(ValueError):
                    shaper.transmit(**(arguments | {field: bad}))
        self.write.assert_not_called()
        self.wait.assert_not_called()
        self.assertEqual(self._transmit(shaper).attempt, 1)


if __name__ == "__main__":
    unittest.main()
