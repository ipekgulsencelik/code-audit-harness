"""Publication ordering and ambiguity tests, without deployment assumptions."""
from dataclasses import replace
import unittest
from unittest.mock import Mock

from codeaudit.application.witnessed_rotation import publish_witnessed_rotation
from codeaudit.domain.trust_anchor import TrustAnchor


class WitnessedRotationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.previous = TrustAnchor("sha256:" + "a" * 64, 1, 100, 200)
        self.proposed = TrustAnchor("sha256:" + "b" * 64, 2, 100, 300)
        self.authority = Mock()
        self.witness = Mock()
        self.authority_publisher = Mock()
        self.witness_publisher = Mock()
        self.authority.current.return_value = self.previous
        self.witness.current.return_value = self.previous
        self.authority_publisher.append.return_value = True
        self.witness_publisher.append.return_value = True

    def publish(self) -> bool:
        return publish_witnessed_rotation(
            self.previous, self.proposed,
            authority=self.authority, witness=self.witness,
            authority_publisher=self.authority_publisher,
            witness_publisher=self.witness_publisher,
        )

    def test_confirmed_witness_first_rotation(self) -> None:
        def advance_witness(previous: TrustAnchor, proposed: TrustAnchor) -> bool:
            self.assertEqual(previous, self.previous)
            self.witness.current.return_value = proposed
            return True

        def advance_authority(previous: TrustAnchor, proposed: TrustAnchor) -> bool:
            self.assertEqual(previous, self.previous)
            self.assertEqual(self.witness.current(), proposed)
            self.authority.current.return_value = proposed
            return True

        self.witness_publisher.append.side_effect = advance_witness
        self.authority_publisher.append.side_effect = advance_authority
        self.assertTrue(self.publish())

    def test_preexisting_mismatch_denied(self) -> None:
        self.witness.current.return_value = self.proposed
        self.assertFalse(self.publish())
        self.witness_publisher.append.assert_not_called()
        self.authority_publisher.append.assert_not_called()

    def test_witness_ambiguous_commit_denies_authority_write(self) -> None:
        self.witness_publisher.append.side_effect = OSError("lost acknowledgement")
        self.assertFalse(self.publish())
        self.witness_publisher.append.assert_called_once()
        self.authority_publisher.append.assert_not_called()

    def test_nonboolean_witness_acknowledgement_denied(self) -> None:
        self.witness_publisher.append.return_value = 1
        self.assertFalse(self.publish())
        self.authority_publisher.append.assert_not_called()

    def test_witness_readback_mismatch_denied(self) -> None:
        self.assertFalse(self.publish())
        self.witness_publisher.append.assert_called_once()
        self.authority_publisher.append.assert_not_called()

    def test_partial_commit_denied_without_retry(self) -> None:
        self.witness.current.side_effect = [self.previous, self.proposed]
        self.authority_publisher.append.return_value = False
        self.assertFalse(self.publish())
        self.witness_publisher.append.assert_called_once()
        self.authority_publisher.append.assert_called_once()

    def test_final_readback_mismatch_denied(self) -> None:
        self.witness.current.side_effect = [self.previous, self.proposed, self.proposed]
        self.assertFalse(self.publish())
        self.authority_publisher.append.assert_called_once()

    def test_invalid_generation_denied_before_reads(self) -> None:
        self.proposed = replace(self.proposed, generation=3)
        self.assertFalse(self.publish())
        self.authority.current.assert_not_called()
        self.witness.current.assert_not_called()
