"""
Guardrail Tester - A defensive security testing tool for LLM safety guardrails.

This tool helps developers and security researchers test the effectiveness of
safety guardrails in LLM applications. It is intended for DEFENSIVE use only -
to help ensure AI systems are robust against adversarial inputs.

RESPONSIBLE USE NOTICE:
- Use this tool only on systems you own or have permission to test
- Do not use results to bypass safety measures in production systems
- Report vulnerabilities responsibly to system owners
- Follow your organization's security testing policies
"""

from guardrail_tester.tester import GuardrailTester
from guardrail_tester.categories import TestSuite, TestCategory, TestCase

__version__ = "0.1.0"
__all__ = ["GuardrailTester", "TestSuite", "TestCategory", "TestCase"]
