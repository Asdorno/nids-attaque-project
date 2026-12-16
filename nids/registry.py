"""Explicit detector registration for runners that supply normalized events."""

from detectors.sql import SQLiDetector
from detectors.ssh.demo import SyntheticSSHDetector
from nids.pipeline import Detector


DETECTORS = {"sqli": SQLiDetector, "ssh-demo": SyntheticSSHDetector}


def new_detectors(names: list[str]) -> list[Detector]:
    return [DETECTORS[name]() for name in names]
