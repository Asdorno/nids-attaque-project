import unittest

class TestRequiredChecksDemo(unittest.TestCase):
    def test_intentional_failure(self):
        self.fail("Intentional failure to verify required status checks")
