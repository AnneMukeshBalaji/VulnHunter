import unittest

from src.extract_functions import extract_functions


class ExtractFunctionsTests(unittest.TestCase):
    def test_extracts_function_name_code_and_one_based_line_range(self):
        source = """#include <stdio.h>
int add(int a, int b) {
  return a + b;
}
static void reset(void) { }
"""
        functions = extract_functions(source)
        self.assertEqual([item["name"] for item in functions], ["add", "reset"])
        self.assertEqual((functions[0]["start_line"], functions[0]["end_line"]), (2, 4))
        self.assertIn("return a + b;", functions[0]["code"])

    def test_empty_source_returns_no_functions(self):
        self.assertEqual(extract_functions("int x;\n"), [])
    def test_cpp_method_uses_the_cpp_grammar(self):
        source = """class Widget {
public:
  int compute(int value) const {
    return value + 1;
  }
};
"""
        functions = extract_functions(source, language="cpp")
        self.assertEqual([item["name"] for item in functions], ["compute"])
        self.assertEqual((functions[0]["start_line"], functions[0]["end_line"]), (3, 5))


if __name__ == "__main__":
    unittest.main()

