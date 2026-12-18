#
# Copyright 2016 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import ast

from bandit.core import issue


def report_issue(check, name):
    return issue.Issue(
        severity=check.get("level", "MEDIUM"),
        confidence="HIGH",
        cwe=check.get("cwe", issue.Cwe.NOTSET),
        text=check["message"].replace("{name}", name),
        ident=name,
        test_id=check.get("id", "LEGACY"),
    )


def blacklist(context, config):
    """Generic blacklist test, B001.

    This generic blacklist test will be called for any encountered node with
    defined blacklist data available. This data is loaded via plugins using
    the 'bandit.blacklists' entry point. Please see the documentation for more
    details. Each blacklist datum has a unique bandit ID that may be used for
    filtering purposes, or alternatively all blacklisting can be filtered using
    the id of this built in test, 'B001'.

    For ``Call`` nodes this returns a single ``Issue`` (or ``None`` if no
    check matched). For ``Import`` and ``ImportFrom`` nodes it returns a
    list of zero or more ``Issue`` objects -- ``None`` if nothing matched,
    otherwise one entry per ``check_id`` that matched the node (with at
    most one Issue per check, even if multiple qualnames or multiple
    imported names on that node match the same check).
    ``BanditTester.run_tests`` accepts both shapes, which lets a single
    ``import subprocess, pickle`` statement report B404 (subprocess)
    alongside B403 (pickle) instead of stopping at the first match -- the
    bug fixed by #1493.
    """
    blacklists = config
    node_type = context.node.__class__.__name__

    if node_type == "Call":
        func = context.node.func
        if isinstance(func, ast.Name) and func.id == "__import__":
            if len(context.node.args):
                if isinstance(
                    context.node.args[0], ast.Constant
                ) and isinstance(context.node.args[0].value, str):
                    name = context.node.args[0].value
                else:
                    # TODO(??): import through a variable, need symbol tab
                    name = "UNKNOWN"
            else:
                name = ""  # handle '__import__()'
        else:
            name = context.call_function_name_qual
            # In the case the Call is an importlib.import, treat the first
            # argument name as an actual import module name.
            # Will produce None if argument is not a literal or identifier
            if name in ["importlib.import_module", "importlib.__import__"]:
                if context.call_args_count > 0:
                    name = context.call_args[0]
                else:
                    name = context.call_keywords["name"]
        for check in blacklists[node_type]:
            for qn in check["qualnames"]:
                if name is not None and name == qn:
                    return report_issue(check, name)

    if node_type.startswith("Import"):
        prefix = ""
        if node_type == "ImportFrom":
            if context.node.module is not None:
                prefix = context.node.module + "."

        # Emit at most one Issue per ``check_id`` per AST node, even when
        # several qualnames on that check match or several names in the
        # import statement match. This matches the pre-fix behaviour for the
        # ``from subprocess import Popen, call`` shape (one B404 finding on
        # the line) while fixing #1493 (one B404 for ``subprocess`` and one
        # B403 for ``pickle`` on ``import subprocess, pickle``).
        results = []
        seen_checks = set()
        for check in blacklists[node_type]:
            check_id = check.get("id")
            if check_id in seen_checks:
                continue
            for name in context.node.names:
                full_name = prefix + name.name
                for qn in check["qualnames"]:
                    if full_name.startswith(qn):
                        seen_checks.add(check_id)
                        results.append(report_issue(check, name.name))
                        # No other qualname on this same ``(check, name)``
                        # pair should produce a second Issue for this node.
                        break
                if check_id in seen_checks:
                    break
        if results:
            return results
