#!/usr/bin/env python3
"""Compile and execute the standalone static stack proof checks (Ubuntu)."""
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[2]
out=ROOT/'build/android-native';out.mkdir(parents=True,exist_ok=True)
command=['g++','-std=c++20','-O2','-Wall','-Wextra','-Werror','-fno-rtti',
         '-I'+str(ROOT/'android/vendor/myvmp/include'),str(ROOT/'android/tests/stack_analysis_checks.cpp'),
         str(ROOT/'android/vendor/myvmp/src/ir/ir.cpp'),str(ROOT/'android/vendor/myvmp/src/ir/analysis.cpp'),
         '-o',str(out/'stack-analysis-checks')]
subprocess.run(command,check=True)
result=subprocess.run([str(out/'stack-analysis-checks')],capture_output=True,text=True,check=True)
log=ROOT/'build/android-milestones/A06-static-stack.log';log.parent.mkdir(parents=True,exist_ok=True)
log.write_text(result.stdout+result.stderr)
print(result.stdout,end='')
