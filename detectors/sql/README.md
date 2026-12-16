# SQL injection detector

`SQLiDetector` in `rules.py` scores normalized HTTP events. The live runner
registers it in `nids/run_scapy_sqli.py`. Tests in `tests/test_sqli.py` cover
ordinary searches, benign punctuation, and synthetic inputs that exercise the
alert rules. The score is a heuristic and can flag benign prose.
