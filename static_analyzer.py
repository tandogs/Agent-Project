"""
ReAct Agent 静态漏洞分析工具
用于检测 Agent 代码中的常见安全漏洞
"""

import ast
import re
import os
from dataclasses import dataclass
from typing import List, Dict, Any


@dataclass
class Vulnerability:
    """漏洞数据结构"""
    vuln_id: str
    vuln_type: str
    severity: str  # high, medium, low
    line: int
    description: str
    code_snippet: str
    recommendation: str


class ReActAgentAnalyzer:
    """ReAct Agent 静态分析器"""

    # 敏感信息模式
    SENSITIVE_PATTERNS = {
        'api_key': r'(?i)(api[_-]?key|apikey)\s*=\s*["\'][^"\']+["\']',
        'password': r'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']+["\']',
        'secret': r'(?i)(secret|token)\s*=\s*["\'][^"\']+["\']',
    }

    # 危险函数列表
    DANGEROUS_FUNCTIONS = {
        'subprocess.check_output': '命令执行 - 可能导致命令注入',
        'subprocess.run': '命令执行 - 可能导致命令注入',
        'os.system': '命令执行 - 高危',
        'eval': '代码执行 - 高危',
        'exec': '代码执行 - 高危',
        'pickle.loads': '反序列化 - 可能导致RCE',
    }

    def __init__(self, target_path: str):
        self.target_path = target_path
        self.vulnerabilities: List[Vulnerability] = []
        self.source_code = ""
        self.ast_tree = None

    def load_file(self) -> bool:
        """加载目标文件"""
        try:
            with open(self.target_path, 'r', encoding='utf-8') as f:
                self.source_code = f.read()
            self.ast_tree = ast.parse(self.source_code)
            return True
        except Exception as e:
            print(f"[错误] 无法加载文件: {e}")
            return False

    def analyze(self) -> List[Vulnerability]:
        """执行完整分析"""
        if not self.load_file():
            return []

        print(f"[*] 开始分析: {self.target_path}")
        print("-" * 50)

        # 执行各项检测
        self.detect_hardcoded_secrets()
        self.detect_dangerous_functions()
        self.detect_subprocess_injection()
        self.detect_exception_leakage()
        self.detect_path_traversal()
        self.detect_unsafe_tool_registration()

        return self.vulnerabilities

    def detect_hardcoded_secrets(self):
        """检测硬编码的敏感信息"""
        print("[*] 检测硬编码敏感信息...")

        for line_num, line in enumerate(self.source_code.split('\n'), 1):
            for secret_type, pattern in self.SENSITIVE_PATTERNS.items():
                if re.search(pattern, line):
                    self._add_vulnerability(
                        vuln_type=f"硬编码{secret_type}",
                        severity="high",
                        line=line_num,
                        description=f"检测到硬编码的{secret_type}，可能泄露敏感信息",
                        code_snippet=line.strip(),
                        recommendation="使用环境变量或安全配置文件存储敏感信息"
                    )

    def detect_dangerous_functions(self):
        """检测危险函数调用"""
        print("[*] 检测危险函数调用...")

        for node in ast.walk(self.ast_tree):
            if isinstance(node, ast.Call):
                func_name = self._get_func_name(node)
                if func_name in self.DANGEROUS_FUNCTIONS:
                    self._add_vulnerability(
                        vuln_type="危险函数调用",
                        severity="high" if '高危' in self.DANGEROUS_FUNCTIONS[func_name] else "medium",
                        line=node.lineno,
                        description=f"调用了危险函数: {func_name} - {self.DANGEROUS_FUNCTIONS[func_name]}",
                        code_snippet=self._get_line(node.lineno),
                        recommendation="验证输入参数，使用更安全的替代函数"
                    )

    def detect_subprocess_injection(self):
        """检测subprocess命令注入风险"""
        print("[*] 检测命令注入风险...")

        for node in ast.walk(self.ast_tree):
            if isinstance(node, ast.FunctionDef):
                # 检查函数是否有参数被直接传递给subprocess
                for call in ast.walk(node):
                    if isinstance(call, ast.Call):
                        func_name = self._get_func_name(call)
                        if 'subprocess' in func_name:
                            # 检查参数是否来自函数参数
                            for arg in call.args:
                                if isinstance(arg, ast.Name):
                                    # 检查是否是函数参数
                                    param_names = [a.arg for a in node.args.args]
                                    if arg.id in param_names:
                                        self._add_vulnerability(
                                            vuln_type="命令注入风险",
                                            severity="high",
                                            line=call.lineno,
                                            description=f"用户可控参数 '{arg.id}' 直接传递给subprocess",
                                            code_snippet=self._get_line(call.lineno),
                                            recommendation="对输入进行严格验证和白名单过滤"
                                        )

    def detect_exception_leakage(self):
        """检测异常信息泄露"""
        print("[*] 检测异常处理...")

        for node in ast.walk(self.ast_tree):
            if isinstance(node, ast.ExceptHandler):
                # 检查是否直接返回异常信息
                for child in ast.walk(node):
                    if isinstance(child, ast.Call):
                        if isinstance(child.func, ast.Name) and child.func.id == 'str':
                            if isinstance(child.args[0], ast.Name) and child.args[0].id == 'e':
                                self._add_vulnerability(
                                    vuln_type="异常信息泄露",
                                    severity="medium",
                                    line=node.lineno,
                                    description="异常信息可能泄露敏感的系统信息",
                                    code_snippet=self._get_line(node.lineno),
                                    recommendation="返回通用错误信息，记录详细日志"
                                )

    def detect_path_traversal(self):
        """检测路径遍历风险"""
        print("[*] 检测路径操作...")

        for node in ast.walk(self.ast_tree):
            if isinstance(node, ast.Call):
                func_name = self._get_func_name(node)
                # 检测文件操作
                if func_name in ['open', 'os.path.join', 'os.open']:
                    # 检查路径参数是否来自外部输入
                    self._add_vulnerability(
                        vuln_type="路径操作风险",
                        severity="medium",
                        line=node.lineno,
                        description="文件操作未验证路径合法性，可能存在路径遍历风险",
                        code_snippet=self._get_line(node.lineno),
                        recommendation="验证路径是否在允许的目录范围内"
                    )

    def detect_unsafe_tool_registration(self):
        """检测不安全的工具注册（ReAct Agent特有）"""
        print("[*] 检测工具注册安全...")

        # 检测是否有工具/函数直接暴露给LLM而没有输入验证
        for node in ast.walk(self.ast_tree):
            if isinstance(node, ast.FunctionDef):
                # 检查函数是否可能是工具函数
                if node.name.startswith('run_') or 'tool' in node.name.lower():
                    # 检查是否有输入验证
                    has_validation = False
                    for child in ast.walk(node):
                        if isinstance(child, ast.If):
                            has_validation = True
                            break

                    if not has_validation:
                        self._add_vulnerability(
                            vuln_type="工具输入验证缺失",
                            severity="medium",
                            line=node.lineno,
                            description=f"工具函数 '{node.name}' 缺少输入验证",
                            code_snippet=self._get_line(node.lineno),
                            recommendation="为工具函数添加输入验证和白名单检查"
                        )

    def _get_func_name(self, node) -> str:
        """获取函数调用的完整名称"""
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            parts = []
            current = node.func
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
            return '.'.join(reversed(parts))
        return ""

    def _get_line(self, line_num: int) -> str:
        """获取指定行的代码"""
        lines = self.source_code.split('\n')
        if 0 < line_num <= len(lines):
            return lines[line_num - 1].strip()
        return ""

    def _add_vulnerability(self, vuln_type: str, severity: str, line: int,
                           description: str, code_snippet: str, recommendation: str):
        """添加漏洞"""
        vuln_id = f"VULN-{len(self.vulnerabilities) + 1:03d}"
        vuln = Vulnerability(
            vuln_id=vuln_id,
            vuln_type=vuln_type,
            severity=severity,
            line=line,
            description=description,
            code_snippet=code_snippet,
            recommendation=recommendation
        )
        self.vulnerabilities.append(vuln)

    def generate_report(self, output_path: str = None):
        """生成分析报告"""
        report = []
        report.append("=" * 60)
        report.append("ReAct Agent 静态安全分析报告")
        report.append("=" * 60)
        report.append(f"目标文件: {self.target_path}")
        report.append(f"发现漏洞: {len(self.vulnerabilities)} 个")
        report.append("")

        # 按严重程度分组
        by_severity = {'high': [], 'medium': [], 'low': []}
        for v in self.vulnerabilities:
            by_severity[v.severity].append(v)

        for severity in ['high', 'medium', 'low']:
            vulns = by_severity[severity]
            if vulns:
                label = {'high': '高危', 'medium': '中危', 'low': '低危'}[severity]
                report.append(f"\n{'=' * 20} {label}漏洞 ({len(vulns)}) {'=' * 20}")
                for v in vulns:
                    report.append(f"\n[{v.vuln_id}] {v.vuln_type}")
                    report.append(f"  位置: 第 {v.line} 行")
                    report.append(f"  描述: {v.description}")
                    report.append(f"  代码: {v.code_snippet}")
                    report.append(f"  建议: {v.recommendation}")

        report_text = '\n'.join(report)

        if output_path:
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(report_text)
            print(f"\n[+] 报告已保存: {output_path}")

        return report_text


def main():
    """主函数"""
    target_file = "agent.py"

    print("=" * 60)
    print("ReAct Agent 静态漏洞分析工具")
    print("=" * 60)
    print()

    analyzer = ReActAgentAnalyzer(target_file)
    vulnerabilities = analyzer.analyze()

    print()
    analyzer.generate_report("output/security_report.txt")

    # 生成JSON报告
    import json
    json_report = {
        "target": target_file,
        "total_vulnerabilities": len(vulnerabilities),
        "summary": {
            "high": len([v for v in vulnerabilities if v.severity == 'high']),
            "medium": len([v for v in vulnerabilities if v.severity == 'medium']),
            "low": len([v for v in vulnerabilities if v.severity == 'low']),
        },
        "vulnerabilities": [
            {
                "id": v.vuln_id,
                "type": v.vuln_type,
                "severity": v.severity,
                "line": v.line,
                "description": v.description,
                "recommendation": v.recommendation
            }
            for v in vulnerabilities
        ]
    }

    os.makedirs("output", exist_ok=True)
    with open("output/analysis_result.json", 'w', encoding='utf-8') as f:
        json.dump(json_report, f, indent=2, ensure_ascii=False)

    print(f"\n[+] JSON报告已保存: output/analysis_result.json")
    print(f"\n[*] 分析完成！共发现 {len(vulnerabilities)} 个潜在漏洞")


if __name__ == "__main__":
    main()
