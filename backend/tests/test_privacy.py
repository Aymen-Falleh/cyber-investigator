import subprocess
import sys


def test_the_model_library_is_told_to_report_nothing_before_it_loads():
    # In a new process, because the order of the imports is what matters.
    code = (
        "import sys, cyberinv, os;"
        "assert 'onnxruntime' not in sys.modules;"
        "assert os.environ['ORT_DISABLE_TELEMETRY'] == '1'"
    )
    subprocess.run([sys.executable, "-c", code], check=True)
