"""
rule_engine.py
==============

CyberShield Rule Engine

Responsibilities:
- Register detection rules
- Enable/Disable rules
- Execute rules
- Maintain rule statistics
- Return triggered detections

Author: CyberShield
"""

from typing import Callable, Dict, List


class RuleEngine:
    """
    Lightweight rule execution engine.

    Each rule is simply a callable that accepts an Event
    and returns either:
        None
    or
        Detection object
    """

    def __init__(self):

        self.rules: Dict[str, Callable] = {}

        self.enabled_rules = set()

        self.execution_count = {}

        self.hit_count = {}

    # ======================================================
    # RULE MANAGEMENT
    # ======================================================

    def register_rule(
        self,
        name: str,
        rule_function: Callable
    ):
        """
        Register a detection rule.
        """

        self.rules[name] = rule_function

        self.enabled_rules.add(name)

        self.execution_count[name] = 0

        self.hit_count[name] = 0

    # ------------------------------------------------------

    def unregister_rule(self, name: str):

        self.rules.pop(name, None)

        self.enabled_rules.discard(name)

        self.execution_count.pop(name, None)

        self.hit_count.pop(name, None)

    # ------------------------------------------------------

    def enable_rule(self, name: str):

        if name in self.rules:

            self.enabled_rules.add(name)

    # ------------------------------------------------------

    def disable_rule(self, name: str):

        self.enabled_rules.discard(name)

    # ======================================================
    # EXECUTION
    # ======================================================

    def execute(self, event):

        """
        Execute all enabled rules
        against a single event.
        """

        detections = []

        for name in self.enabled_rules:

            rule = self.rules[name]

            self.execution_count[name] += 1

            result = rule(event)

            if result is not None:

                detections.append(result)

                self.hit_count[name] += 1

        return detections

    # ======================================================
    # STATISTICS
    # ======================================================

    def statistics(self):

        stats = {}

        for rule in self.rules:

            executed = self.execution_count[rule]

            hits = self.hit_count[rule]

            hit_rate = 0

            if executed > 0:

                hit_rate = round(

                    hits / executed,

                    2

                )

            stats[rule] = {

                "enabled":

                    rule in self.enabled_rules,

                "executed":

                    executed,

                "hits":

                    hits,

                "hit_rate":

                    hit_rate

            }

        return stats

    # ======================================================
    # UTILITIES
    # ======================================================

    def list_rules(self):

        return list(self.rules.keys())

    def clear_statistics(self):

        for rule in self.rules:

            self.execution_count[rule] = 0

            self.hit_count[rule] = 0

    def reset(self):

        self.rules.clear()

        self.enabled_rules.clear()

        self.execution_count.clear()

        self.hit_count.clear()

    # ======================================================
    # STATUS
    # ======================================================

    def status(self):

        return {

            "registered_rules":

                len(self.rules),

            "enabled_rules":

                len(self.enabled_rules),

            "disabled_rules":

                len(self.rules) -

                len(self.enabled_rules)

        }
    