import textwrap
import unittest

from llmprobe.sast.analyzer import analyze_source


def rules(src: str) -> list[str]:
    return sorted(f.rule_id for f in analyze_source(textwrap.dedent(src)))


class TaintToSinkTests(unittest.TestCase):
    def test_openai_output_to_shell(self):
        src = """
        import subprocess
        from openai import OpenAI
        client = OpenAI()
        def run(task):
            resp = client.chat.completions.create(model="m", max_tokens=50,
                                                  messages=[{"role": "user", "content": task}])
            cmd = resp.choices[0].message.content.strip()
            subprocess.run(cmd, shell=True)
        """
        self.assertEqual(rules(src), ["LLM-EXEC"])

    def test_anthropic_output_to_eval_through_helper(self):
        src = """
        import anthropic
        client = anthropic.Anthropic()
        def ask(q):
            msg = client.messages.create(model="m", max_tokens=100, messages=[{"role": "user", "content": q}])
            return msg.content[0].text
        def calc(q):
            answer = ask(q)
            return eval(answer)
        """
        self.assertEqual(rules(src), ["LLM-EXEC"])

    def test_llm_chosen_url_is_ssrf(self):
        src = """
        import requests
        from openai import OpenAI
        client = OpenAI()
        def browse(task):
            resp = client.chat.completions.create(model="m", max_tokens=50,
                                                  messages=[{"role": "user", "content": task}])
            url = resp.choices[0].message.content.strip()
            return requests.get(url, timeout=5).text
        """
        self.assertEqual(rules(src), ["LLM-SSRF"])

    def test_llm_text_in_body_or_fixed_url_is_not_ssrf(self):
        src = """
        import requests
        def post_summary(llm, doc):
            summary = llm.invoke("summarize " + doc)
            requests.post("https://api.internal/notes", json={"text": summary}, timeout=5)
            return requests.get("https://example.com/status", timeout=5)
        """
        self.assertEqual(rules(src), [])

    def test_dict_get_is_not_http_sink(self):
        src = """
        def pick(llm, cfg):
            key = llm.invoke("which key?")
            return cfg.get(key)
        """
        self.assertEqual(rules(src), [])

    def test_llm_generated_sql(self):
        src = """
        def lookup(cur, question, llm):
            sql = llm.invoke(f"Write SQL for: {question}")
            cur.execute(sql)
        """
        self.assertEqual(rules(src), ["LLM-SQL"])

    def test_llm_output_as_markup_and_template(self):
        src = """
        from markupsafe import Markup
        from flask import render_template_string
        def view(chain, q):
            out = chain.invoke(q)
            a = Markup(out)
            return render_template_string(out)
        """
        self.assertEqual(rules(src), ["LLM-HTML", "LLM-HTML"])
        sev = sorted(f.severity for f in analyze_source(textwrap.dedent(src)))
        self.assertEqual(sev, ["critical", "high"])

    def test_sanitizer_stops_taint(self):
        src = """
        import html
        from markupsafe import Markup
        def view(chain, q):
            out = chain.invoke(q)
            return Markup(html.escape(out))
        """
        self.assertEqual(rules(src), [])

    def test_user_input_in_system_prompt(self):
        src = """
        from flask import request
        def chat(client):
            name = request.json["name"]
            msgs = [{"role": "system", "content": f"You help {name}"}]
            return client.messages.create(model="m", max_tokens=10, messages=msgs)
        """
        self.assertEqual(rules(src), ["PROMPT-INJECTION-SYSTEM"])

    def test_user_taint_crosses_function_parameters(self):
        src = """
        import json
        def build(data):
            return [{"role": "system", "content": "Hi " + data["name"]}]
        def handler(self):
            data = json.loads(self.rfile.read(10))
            build(data)
        """
        self.assertEqual(rules(src), ["PROMPT-INJECTION-SYSTEM"])

    def test_sql_injection_and_formatting(self):
        src = """
        from flask import request
        def a(cur):
            cur.execute("SELECT * FROM t WHERE id = " + request.args["id"])
        def b(cur, table):
            cur.execute(f"SELECT * FROM {table}")
        def c(cur, x):
            cur.execute("SELECT * FROM t WHERE id = ?", (x,))
        """
        self.assertEqual(rules(src), ["SQL-FORMAT", "SQLI"])


class ConfigRuleTests(unittest.TestCase):
    def test_misc_rules(self):
        src = """
        import pickle, requests, yaml
        def f(app, blob, text):
            requests.get("https://x", verify=False)
            app.run(debug=True)
            pickle.loads(blob)
            yaml.load(text)
            yaml.load(text, Loader=yaml.SafeLoader)
        """
        self.assertEqual(rules(src), ["DEBUG-MODE", "TLS-VERIFY-OFF", "UNSAFE-DESERIALIZE", "UNSAFE-YAML"])

    def test_missing_max_tokens(self):
        src = """
        def f(client):
            client.chat.completions.create(model="m", messages=[])
        """
        self.assertEqual(rules(src), ["LLM-NO-MAX-TOKENS"])

    def test_hardcoded_secret_and_suppression(self):
        key = "sk-" + "proj" + "A1b2C3d4E5f6G7h8I9j0"
        src = f'OPENAI_KEY = "{key}"\nOTHER = "{key}"  # llmprobe: ignore\n'
        found = analyze_source(src)
        self.assertEqual([f.rule_id for f in found], ["HARDCODED-SECRET"])
        self.assertNotIn(key, found[0].evidence)  # reports never contain the full secret

    def test_syntax_error_is_reported_not_raised(self):
        self.assertEqual(rules("def broken(:\n"), ["PARSE-ERROR"])


if __name__ == "__main__":
    unittest.main()
