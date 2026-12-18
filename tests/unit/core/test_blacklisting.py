#
# Copyright 2016 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import ast

import testtools

from bandit.core import blacklisting


class BlacklistingTests(testtools.TestCase):
    def test_report_issue(self):
        data = {"level": "HIGH", "message": "test {name}", "id": "B000"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("B000", issue_dict["test_id"])
        self.assertEqual("HIGH", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])

    def test_report_issue_defaults(self):
        data = {"message": "test {name}"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("LEGACY", issue_dict["test_id"])
        self.assertEqual("MEDIUM", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])

    # Regression tests for issue #1493: combining two imports on one line
    # (``import subprocess, pickle``) used to drop the B404 finding for
    # ``subprocess`` because ``blacklist()`` returned on the first matching
    # ``(check, name)`` pair. The fix collects every check that matched the
    # AST node and returns a list (or ``None`` if nothing matched), so
    # ``BanditTester`` can iterate them. Each test below pins one of those
    # contracts.

    def _ctx(self, source):
        """Build a minimal Context that wraps the given source as one Import
        node and exposes the attribute ``blacklist`` reads (``node``,
        ``call_function_name_qual``, ``call_args``, ``call_args_count``,
        ``call_keywords``) so the existing module code runs unchanged."""
        tree = ast.parse(source)
        # The tests below only exercise Import / ImportFrom branches, so the
        # tree is expected to contain a single top-level statement.
        node = tree.body[0]
        return _CtxShim(node=node)

    def test_import_combined_returns_both_findings(self):
        # ``import subprocess, pickle`` should report B404 for subprocess
        # AND B403 for pickle. Before the fix only B403 was reported.
        ctx = self._ctx("import subprocess, pickle")
        config = {
            "Import": [
                {
                    "id": "B404",
                    "level": "LOW",
                    "message": "Consider subprocess ({name}).",
                    "qualnames": ["subprocess"],
                    "cwe": 78,
                },
                {
                    "id": "B403",
                    "level": "LOW",
                    "message": "Consider pickle ({name}).",
                    "qualnames": ["pickle"],
                    "cwe": 502,
                },
            ]
        }

        result = blacklisting.blacklist(ctx, config)

        self.assertIsInstance(result, list)
        self.assertEqual(2, len(result))
        ids = sorted(r.test_id for r in result)
        self.assertEqual(["B403", "B404"], ids)

    def test_import_combined_reverse_order_still_returns_both(self):
        # The fix must not depend on the order of names in the import
        # statement: ``import pickle, subprocess`` is the same shape as the
        # previous test, just with the names swapped.
        ctx = self._ctx("import pickle, subprocess")
        config = {
            "Import": [
                {
                    "id": "B404",
                    "level": "LOW",
                    "message": "Consider subprocess ({name}).",
                    "qualnames": ["subprocess"],
                    "cwe": 78,
                },
                {
                    "id": "B403",
                    "level": "LOW",
                    "message": "Consider pickle ({name}).",
                    "qualnames": ["pickle"],
                    "cwe": 502,
                },
            ]
        }

        result = blacklisting.blacklist(ctx, config)

        self.assertIsInstance(result, list)
        self.assertEqual(2, len(result))
        ids = sorted(r.test_id for r in result)
        self.assertEqual(["B403", "B404"], ids)

    def test_import_combined_three_checks(self):
        # Three checks, three matches on a single ``import`` statement:
        # ``import subprocess, pickle, telnetlib`` should report B401
        # (telnetlib), B403 (pickle) and B404 (subprocess) — three findings,
        # not just the first one. This is the strict superset of the issue
        # reproducer: any number of checks matched on one line all surface.
        ctx = self._ctx("import subprocess, pickle, telnetlib")
        config = {
            "Import": [
                {
                    "id": "B404",
                    "level": "LOW",
                    "message": "Consider subprocess ({name}).",
                    "qualnames": ["subprocess"],
                    "cwe": 78,
                },
                {
                    "id": "B403",
                    "level": "LOW",
                    "message": "Consider pickle ({name}).",
                    "qualnames": ["pickle"],
                    "cwe": 502,
                },
                {
                    "id": "B401",
                    "level": "HIGH",
                    "message": "Consider telnetlib ({name}).",
                    "qualnames": ["telnetlib"],
                    "cwe": 319,
                },
            ]
        }

        result = blacklisting.blacklist(ctx, config)

        self.assertIsInstance(result, list)
        self.assertEqual(3, len(result))
        ids = sorted(r.test_id for r in result)
        self.assertEqual(["B401", "B403", "B404"], ids)

    def test_import_single_match_returns_list_of_one(self):
        # Even a single match is now returned as a list so the tester
        # contract is uniform.
        ctx = self._ctx("import pickle")
        config = {
            "Import": [
                {
                    "id": "B403",
                    "level": "LOW",
                    "message": "Consider pickle ({name}).",
                    "qualnames": ["pickle"],
                    "cwe": 502,
                },
            ]
        }

        result = blacklisting.blacklist(ctx, config)

        self.assertIsInstance(result, list)
        self.assertEqual(1, len(result))
        self.assertEqual("B403", result[0].test_id)

    def test_import_no_match_returns_none(self):
        # No matching qualnames -> ``None`` (the historical contract for
        # ``blacklist`` on Call nodes), not an empty list. The tester
        # accepts both.
        ctx = self._ctx("import os")
        config = {
            "Import": [
                {
                    "id": "B404",
                    "level": "LOW",
                    "message": "Consider subprocess ({name}).",
                    "qualnames": ["subprocess"],
                    "cwe": 78,
                },
            ]
        }

        result = blacklisting.blacklist(ctx, config)

        self.assertIsNone(result)

    def test_import_same_check_deduped_per_node(self):
        # One check that matches multiple names in a single statement still
        # produces a single Issue — the pre-fix behaviour for
        # ``from subprocess import Popen, call`` (one B404 finding) is
        # preserved. Reporting B404 twice on the same line would be a
        # regression on top of the bug being fixed.
        ctx = self._ctx("from subprocess import Popen, call")
        config = {
            "ImportFrom": [
                {
                    "id": "B404",
                    "level": "LOW",
                    "message": "Consider subprocess ({name}).",
                    "qualnames": ["subprocess"],
                    "cwe": 78,
                },
            ]
        }

        result = blacklisting.blacklist(ctx, config)

        self.assertIsInstance(result, list)
        self.assertEqual(1, len(result))
        self.assertEqual("B404", result[0].test_id)

    def test_import_multiple_qualnames_same_check_reported_once(self):
        # When a check has multiple qualnames that all match the same
        # import (e.g. ``xml.etree.cElementTree`` and
        # ``xml.etree.ElementTree`` both start with ``xml.etree``), only
        # one Issue per check per node should be produced. The break in the
        # qualname loop is what enforces this.
        ctx = self._ctx("import xml.etree.ElementTree")
        config = {
            "Import": [
                {
                    "id": "B405",
                    "level": "LOW",
                    "message": "Consider xml ({name}).",
                    "qualnames": [
                        "xml.etree.ElementTree",
                        "xml.etree.cElementTree",
                    ],
                    "cwe": 20,
                },
            ]
        }

        result = blacklisting.blacklist(ctx, config)

        self.assertIsInstance(result, list)
        self.assertEqual(1, len(result))
        self.assertEqual("B405", result[0].test_id)


class _CtxShim:
    """Minimal stand-in for ``bandit.core.context.Context`` for unit tests
    that exercise ``blacklist.blacklist`` directly. ``blacklist`` only
    reads ``node``, ``call_function_name_qual``, ``call_args``,
    ``call_args_count`` and ``call_keywords`` off the context, so a plain
    object with those attributes is enough.

    The Call branch is not exercised by these regression tests, but the
    attributes are populated to None so a stray reference would still
    behave like an empty context rather than raising AttributeError.
    """

    def __init__(self, node):
        self.node = node
        self.call_function_name_qual = None
        self.call_args = None
        self.call_args_count = None
        self.call_keywords = {}
