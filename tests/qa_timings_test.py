import unittest

from qa_timings import summarize


class Timings(unittest.TestCase):
    def test_nearest_rank_p95_and_median_in_milliseconds(self):
        samples = [n / 1000 for n in range(20, 0, -1)]
        self.assertEqual(
            summarize(samples),
            {"count": 20, "median_ms": 10.5, "p95_ms": 19, "max_ms": 20},
        )

    def test_empty_measurement_is_not_a_zero(self):
        with self.assertRaises(ValueError):
            summarize([])


if __name__ == "__main__":
    unittest.main()
