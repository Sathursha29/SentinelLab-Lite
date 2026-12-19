import unittest
from evaluation.ssh_eval import metrics, predict, scenarios


class EvaluationTests(unittest.TestCase):
    def test_matrix(self):
        counts, rates = metrics([(True,True)]*2+[(False,True),(True,False),(False,False)])
        self.assertEqual(counts, dict(TP=2, FP=1, FN=1, TN=1))
        self.assertAlmostEqual(rates["F1"], 2/3)
        self.assertEqual(rates["Accuracy"], 0.6)
        self.assertEqual(rates["False positive rate"], 0.5)

    def test_undefined(self):
        self.assertTrue(all(v is None for v in metrics([])[1].values()))
        self.assertIsNone(metrics([(True,False)])[1]["Precision"])

    def test_rules(self):
        for name, rule, _, lines in scenarios():
            with self.subTest(name=name):
                self.assertEqual(predict(lines), (rule, 0, 0))

    def test_ambiguous_evidence(self):
        cases = scenarios()
        self.assertTrue(any(x[3] == y[3] and x[2] != y[2] for x in cases for y in cases))
