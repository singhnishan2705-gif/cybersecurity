"""
rule_loader.py
==============

CyberShield Rule Loader

Responsibilities:
- Load detection rules
- Register rules with the Rule Engine
- Enable/Disable rules
- Reload rules
- Provide rule information

Author: CyberShield
"""

from detection.rules import RULES


class RuleLoader:
    """
    Loads all available detection rules and
    registers them with the Rule Engine.
    """

    def __init__(self, rule_engine):

        self.rule_engine = rule_engine

        self.loaded_rules = {}

    # =====================================================
    # LOAD RULES
    # =====================================================

    def load_rules(self):
        """
        Load every rule defined in rules.py
        """

        self.loaded_rules.clear()

        for rule in RULES:

            self.rule_engine.register_rule(

                rule.RULE_NAME,

                rule.evaluate

            )

            self.loaded_rules[rule.RULE_NAME] = rule

        print(

            f"[Rule Loader] Loaded "

            f"{len(self.loaded_rules)} rules."

        )

    # =====================================================
    # RELOAD RULES
    # =====================================================

    def reload_rules(self):
        """
        Reload every detection rule.
        """

        self.rule_engine.reset()

        self.load_rules()

        print(

            "[Rule Loader] Rules reloaded."

        )

    # =====================================================
    # ENABLE RULE
    # =====================================================

    def enable_rule(self, rule_name):

        self.rule_engine.enable_rule(rule_name)

    # =====================================================
    # DISABLE RULE
    # =====================================================

    def disable_rule(self, rule_name):

        self.rule_engine.disable_rule(rule_name)

    # =====================================================
    # GET RULE
    # =====================================================

    def get_rule(self, rule_name):

        return self.loaded_rules.get(rule_name)

    # =====================================================
    # LIST RULES
    # =====================================================

    def list_rules(self):

        return list(self.loaded_rules.keys())

    # =====================================================
    # RULE INFORMATION
    # =====================================================

    def rule_information(self):

        information = []

        for rule in self.loaded_rules.values():

            information.append(

                {

                    "name":

                        rule.RULE_NAME,

                    "severity":

                        rule.SEVERITY,

                    "confidence":

                        rule.CONFIDENCE

                }

            )

        return information

    # =====================================================
    # STATUS
    # =====================================================

    def status(self):

        return {

            "loaded_rules":

                len(self.loaded_rules),

            "registered_rules":

                len(self.rule_engine.list_rules()),

            "enabled_rules":

                len(self.rule_engine.enabled_rules)

        }