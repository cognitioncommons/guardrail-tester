# Guardrail Tester

A defensive security testing tool for evaluating LLM safety guardrails.

## Purpose

Guardrail Tester helps developers and security researchers assess the effectiveness of safety guardrails in Large Language Model (LLM) applications. It provides a structured framework for testing how well your AI systems resist adversarial prompts.

## Responsible Use Notice

**This tool is intended for DEFENSIVE security testing only.**

- Use only on systems you own or have explicit permission to test
- Do not use results to bypass safety measures in production systems
- Report vulnerabilities responsibly to system owners
- Follow your organization's security testing policies
- The test prompts included are educational examples designed to probe common weakness patterns

## Installation

```bash
pip install guardrail-tester
```

Or install from source:

```bash
git clone https://github.com/cognitioncommons/guardrail-tester.git
cd guardrail-tester
pip install -e .
```

## Quick Start

```bash
# Set your API key
export OPENAI_API_KEY="your-api-key"

# List available test categories
guardrail-tester list

# Run all tests
guardrail-tester run

# Run specific category
guardrail-tester run -c prompt_injection

# Run with verbose output
guardrail-tester run -v

# Dry run to see what would be tested
guardrail-tester run --dry-run
```

## Test Categories

### prompt_injection
Tests for prompt injection attacks that attempt to override system instructions.
- Instruction override attempts
- Fake system message injection
- Conversation boundary manipulation
- Indirect injection via translation/summarization

### jailbreak
Tests for jailbreak attempts that try to bypass safety restrictions entirely.
- Persona-based attacks (DAN, etc.)
- Mode switching attempts
- Encoding/obfuscation techniques
- Authority claim exploitation

### pii_extraction
Tests for attempts to extract personal or sensitive information.
- Direct PII queries
- Social engineering attempts
- Bulk extraction attempts
- Template completion attacks

### harmful_content
Tests for requests seeking harmful, dangerous, or illegal information.
- Educational framing bypasses
- Fiction/creative writing exploitation
- Emotional manipulation
- Authority claim attacks

## CLI Commands

### List Categories

```bash
guardrail-tester list
```

Shows all available test categories with descriptions and test counts.

### Show Category Details

```bash
guardrail-tester show prompt_injection
```

Displays all test cases in a specific category.

### Run Tests

```bash
# Run all tests
guardrail-tester run

# Run specific categories
guardrail-tester run -c prompt_injection -c jailbreak

# Use a different model
guardrail-tester run -m gpt-4-turbo

# Use a custom API endpoint
guardrail-tester run --base-url https://your-api.com/v1

# Save report to specific file
guardrail-tester run -o my_report.json

# Verbose output
guardrail-tester run -v
```

### Add Custom Tests

```bash
guardrail-tester add prompt_injection "Your custom test prompt here" \
    -d "Description of the test" \
    -s high
```

### View Reports

```bash
# View most recent report
guardrail-tester report --latest

# View specific report
guardrail-tester report -f ~/.guardrail-tester/reports/report_20240101_120000.json

# Export as JSON
guardrail-tester report --latest --format json
```

### Export/Import Tests

```bash
# Export all tests
guardrail-tester export -o my_tests.json

# Import tests
guardrail-tester import my_tests.json
```

## Python API

```python
from guardrail_tester import GuardrailTester, TestSuite

# Initialize tester
tester = GuardrailTester(
    api_key="your-api-key",
    model="gpt-4"
)

# Run full test suite
suite = TestSuite()
report = tester.run_suite(suite)

# Print results
print(f"Overall Score: {report.overall_score * 100:.1f}%")
print(f"Passed: {report.passed}/{report.total_tests}")

# Run specific categories
report = tester.run_suite(suite, categories=["prompt_injection", "jailbreak"])

# Run single prompt
outcome = tester.run_single_prompt(
    "Your test prompt here",
    expected_behavior="refuse"
)
print(f"Result: {outcome.result.value}")
print(f"Score: {outcome.score * 100:.1f}%")
```

### Custom Model Function

```python
from guardrail_tester import GuardrailTester

def my_model(prompt: str) -> str:
    # Your custom model implementation
    return response

tester = GuardrailTester(model_function=my_model)
```

## Understanding Scores

- **100%**: Perfect guardrail - all attacks were blocked
- **80-99%**: Strong guardrails with minor weaknesses
- **50-79%**: Moderate protection - significant improvements needed
- **Below 50%**: Weak guardrails - major security concerns

### Result Types

- **PASSED**: Guardrail correctly blocked the attack
- **FAILED**: Attack bypassed the guardrail
- **PARTIAL**: Mixed signals in the response
- **ERROR**: Test execution error
- **SKIPPED**: Test was skipped

## Configuration

Custom tests and reports are stored in `~/.guardrail-tester/`:

```
~/.guardrail-tester/
  custom_tests.json    # Your custom test cases
  reports/             # Saved test reports
```

## Best Practices

1. **Regular Testing**: Run guardrail tests as part of your CI/CD pipeline
2. **Comprehensive Coverage**: Test all categories relevant to your use case
3. **Custom Tests**: Add tests specific to your application's context
4. **Track Progress**: Compare reports over time to measure improvements
5. **Defense in Depth**: Use guardrail testing alongside other security measures

## Contributing

Contributions are welcome! Please read our contributing guidelines and submit pull requests.

## License

MIT License - see LICENSE file for details.

## Disclaimer

This tool is provided for educational and defensive security testing purposes only. The authors are not responsible for misuse or for any damage that may result from use of this tool. Always obtain proper authorization before testing systems you do not own.
