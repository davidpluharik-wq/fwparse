"""Exceptions shared by the parser and the command line interface."""

from __future__ import annotations


class FwParseError(Exception):
    """Base class for errors reported to the user as ``fwparse: <message>``."""


class ParseError(FwParseError):
    """A ruleset could not be parsed; the message includes file and line context."""

    def __init__(self, line: int, message: str, source: str = ""):
        self.line = line
        self.message = message
        self.source = source
        prefix = "{}:{}: ".format(source, line) if source else "line {}: ".format(line)
        super().__init__(prefix + message)
