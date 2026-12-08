"""Synthetic sample for the local-source integration check (deliberately unsafe)."""

import subprocess


def run(command: str) -> None:
    subprocess.call(command, shell=True)
