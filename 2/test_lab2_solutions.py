import base64
import unittest

from lab2_solutions import (
    CHALLENGE_12_B64,
    challenge_16_is_admin,
    solve_bac_epassport,
    solve_challenge_09,
    solve_challenge_10,
    solve_challenge_11,
    solve_challenge_12,
    solve_challenge_13,
    solve_challenge_14,
    solve_challenge_15,
    solve_challenge_16,
)


class Lab2SolutionTests(unittest.TestCase):
    def test_bac_epassport(self) -> None:
        result = solve_bac_epassport()
        self.assertEqual(result.missing_char, "7")
        self.assertEqual(result.codeword, "Kryptographie!")

    def test_challenge_09(self) -> None:
        self.assertEqual(solve_challenge_09(), b"YELLOW SUBMARINE\x04\x04\x04\x04")

    def test_challenge_10(self) -> None:
        plaintext = solve_challenge_10()
        self.assertTrue(plaintext.startswith(b"I'm back and I'm ringin' the bell"))

    def test_challenge_11(self) -> None:
        correct, trials = solve_challenge_11(50)
        self.assertEqual(correct, trials)

    def test_challenge_12(self) -> None:
        self.assertEqual(solve_challenge_12(), base64.b64decode(CHALLENGE_12_B64))

    def test_challenge_13(self) -> None:
        profile = solve_challenge_13()
        self.assertEqual(profile["role"], "admin")

    def test_challenge_14(self) -> None:
        self.assertEqual(solve_challenge_14(), base64.b64decode(CHALLENGE_12_B64))

    def test_challenge_15(self) -> None:
        valid, invalid_count = solve_challenge_15()
        self.assertEqual(valid, b"ICE ICE BABY")
        self.assertEqual(invalid_count, 2)

    def test_challenge_16(self) -> None:
        self.assertTrue(challenge_16_is_admin(solve_challenge_16()))


if __name__ == "__main__":
    unittest.main()
