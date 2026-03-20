import subprocess
import shutil
import os
import time
import uuid

BASE = os.path.expanduser("~/sandbox")

def run_file(file_path):
    session = str(uuid.uuid4())
    work_dir = os.path.join(BASE, "work", session)
    os.makedirs(work_dir)

    target = os.path.join(work_dir, os.path.basename(file_path))
    shutil.copy(file_path, target)

    start = time.time()
    try:
        result = subprocess.run(
            ["python3", target],
            capture_output=True,
            text=True,
            timeout=5
        )
        status = "ok"
    except subprocess.TimeoutExpired:
        status = "timeout"
        result = None

    end = time.time()

    log = {
        "status": status,
        "time": end - start,
        "stdout": result.stdout if result else "",
        "stderr": result.stderr if result else ""
    }

    shutil.rmtree(work_dir)

    return log