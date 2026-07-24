"""Fuzzing harness for the Vera front end — see README.md.

Not part of the distributed package (``[tool.setuptools.packages.find]``
includes only ``vera*``); this exists so ``fuzz.vera_targets`` is an
ordinary importable module for mypy, pytest, and killer_rabbit's ``-m``.
"""
