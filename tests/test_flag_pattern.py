"""Flag pattern behaviour. No CTFd import required."""
import unittest

from utils.flag_pattern import overlay_flag_pattern, parse_flag_pattern


class FlagPatternTests(unittest.TestCase):
    def test_static_round_trip(self):
        parsed = parse_flag_pattern('CTF{static_flag}')
        self.assertEqual(parsed['flag_mode'], 'static')
        self.assertEqual(parsed['flag_prefix'], 'CTF{static_flag}')
        self.assertEqual(parsed['flag_suffix'], '')

    def test_random_keeps_braces_that_were_typed(self):
        parsed = parse_flag_pattern('CTF{<ran_8>}')
        self.assertEqual(parsed['flag_prefix'], 'CTF{')
        self.assertEqual(parsed['flag_suffix'], '}')
        self.assertEqual(parsed['random_flag_length'], 8)

    def test_empty_side_is_not_given_a_brace(self):
        parsed = parse_flag_pattern('flag_<ran_8>')
        self.assertEqual(parsed['flag_prefix'], 'flag_')
        self.assertEqual(parsed['flag_suffix'], '')

    def test_short_random_is_raised_to_8(self):
        self.assertEqual(parse_flag_pattern('CTF{<ran_4>}')['random_flag_length'], 8)

    def test_two_tokens_are_rejected(self):
        with self.assertRaises(ValueError):
            parse_flag_pattern('CTF{<ran_8>_<ran_8>}')

    def test_pattern_overwrites_a_stale_suffix(self):
        # This is the update that used to produce CTF{myflag}}.
        data = overlay_flag_pattern({
            'flag_pattern': 'CTF{myflag}',
            'flag_mode': 'random',
            'flag_prefix': 'CTF{',
            'flag_suffix': '}',
            'random_flag_length': 8,
        })
        self.assertEqual(data['flag_mode'], 'static')
        self.assertEqual(data['flag_prefix'], 'CTF{myflag}')
        self.assertEqual(data['flag_suffix'], '')
        self.assertEqual(data['flag_prefix'] + data['flag_suffix'], 'CTF{myflag}')

    def test_explicit_empty_suffix_stays_empty(self):
        data = overlay_flag_pattern({
            'flag_prefix': 'CTF{myflag}',
            'flag_suffix': '',
        })
        self.assertEqual(data['flag_suffix'], '')

    def test_none_suffix_becomes_empty_string(self):
        data = overlay_flag_pattern({'flag_suffix': None, 'flag_prefix': 'CTF{x}'})
        self.assertEqual(data['flag_suffix'], '')
        self.assertNotEqual(data['flag_suffix'], 'None')


if __name__ == '__main__':
    unittest.main()
