# Adding a detector

1. Create `detectors/<threat>.py`.
2. Consume `TrafficEvent`; do not parse T-Pot logs inside the detector.
3. Return `Finding` with explainable `reasons`.
4. Add benign and suspicious fixtures under `tests/fixtures/<threat>/`.
5. Add unit tests under `tests/`.
6. Document thresholds, required fields, time windows, and false positives.
7. Run the complete test suite before opening a pull request.

For SQL injection, isolated punctuation is deliberately not enough to classify
a request as suspicious: names, search terms, and normal text can contain
apostrophes or parentheses. The initial scorer looks for combinations of
independent structural signals and remains alert-only while thresholds are
being calibrated.

Pull requests should state whether the change affects detection only, scoring, or enforcement. Enforcement changes require explicit review by the team because they can block legitimate traffic.

