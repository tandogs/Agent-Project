import os
import json
import subprocess
from openai import OpenAI

# 1. 基础配置
client = OpenAI(
    api_key="12345678thy",
)

TARGET_FILE = "targets/challenge"
LOG_FILE = "logs/run.txt"


def run_radare2(command):
    """调用 Radare2 执行命令"""
    # 比如传入 'afl' 列出所有函数
    try:
        # r2 -q -c "命令" 文件路径
        result = subprocess.check_output(['r2', '-q', '-c', command, TARGET_FILE], text=True)
        return result
    except Exception as e:
        return str(e)


def run_ghidra(function_name):
    """调用 Ghidra 获取反编译代码"""
    ghidra_path = "/你的Ghidra解压路径/support/analyzeHeadless"
    return f"[系统提示] 这里将返回 {function_name} 函数的伪代码内容。"


# 4. 记录日志的函数
def log_action(text):
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(text + "\n")
    print(text)


# 5. 主循环（大脑开始思考并调用双手）
def main():
    if not os.path.exists("logs"):
        os.makedirs("logs")

    log_action("=== 开始对 target/challenge 进行静态分析 ===")

    system_prompt = """
    你是一个逆向工程专家。你需要分析 targets/challenge 里的漏洞。
    你有两个工具可以使用：
    1. Radare2：用于获取函数列表、汇编代码。
    2. Ghidra：用于获取特定函数的伪代码。
    请先观察函数列表，然后找出漏洞，最后输出一段严格的 JSON 格式结果。
    """

    # 这里是简化版的思考流程演示
    log_action("Thought: 我需要先看看程序里有哪些函数。我将调用 Radare2 工具。")
    functions = run_radare2("afl")
    log_action("Action: run_radare2('afl')")
    log_action(f"Observation: \n{functions[:200]}... (截断)")

    # ... 在真实的 ReAct 中，这里会把 Observation 喂给大模型，让它决定下一步。
    # 出于简单起见，你需要查阅 OpenAI 的 Tool Calling 文档，将 run_radare2 注册为大模型的工具。

    # 6. 生成最终报告
    vuln_result = {
        "vuln_type": "stack_buffer_overflow",
        "location": "main",
        "cause": "用户输入通过某个函数直接写入了固定大小的栈空间，导致溢出。"
    }

    # 将结果写入 output 文件夹
    if not os.path.exists("output"):
        os.makedirs("output")
    with open("output/vuln.json", "w", encoding="utf-8") as f:
        json.dump(vuln_result, f, indent=4, ensure_ascii=False)

    log_action("=== 分析结束，已生成 vuln.json ===")


if __name__ == "__main__":
    main()