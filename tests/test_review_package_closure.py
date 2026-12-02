"""The trusted launcher must admit exactly the packaged service files."""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1] / 'packaging/linux/review'

def modules(path):
    tree = ast.parse(path.read_text(encoding='utf-8'))
    return next(ast.literal_eval(n.value) for n in tree.body
                if isinstance(n, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == 'MODULES' for t in n.targets))

class ReviewPayloadClosureTests(unittest.TestCase):
    def test_exact_trusted_service_payload(self):
        launcher = modules(ROOT / 'entry.py')
        builder = modules(ROOT / 'build_review_deb.py')
        self.assertEqual(launcher, builder)
        self.assertIn('review_wire', launcher)
        self.assertEqual(len(set(launcher)),len(launcher))

if __name__ == '__main__': unittest.main()
