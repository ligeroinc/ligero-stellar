#!/usr/bin/env python3
"""Build the pinned public Dawn/WebGPU dependency in an isolated directory."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REVISION = 'cec4482eccee45696a7c0019e750c77f101ced04'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory', type=Path, default=ROOT/'build/deps')
    p.add_argument('--jobs', type=int, default=os.cpu_count() or 8)
    p.add_argument('--cc', default='/usr/bin/clang' if sys.platform == 'darwin' else 'clang')
    p.add_argument('--cxx', default='/usr/bin/clang++' if sys.platform == 'darwin' else 'clang++')
    a = p.parse_args()
    if a.jobs < 1: p.error('--jobs must be positive')
    base=a.directory.resolve(); base.mkdir(parents=True, exist_ok=True)
    source=base/'dawn'; build=base/'dawn-build'; install=base/'install'
    def run(cmd): subprocess.run(list(map(str,cmd)), check=True)
    if not source.exists():
        run(['git','init',source])
        run(['git','-C',source,'remote','add','origin','https://dawn.googlesource.com/dawn'])
        run(['git','-C',source,'fetch','--depth','1','origin',REVISION])
        run(['git','-C',source,'checkout','--detach',REVISION])
    actual=subprocess.check_output(['git','-C',str(source),'rev-parse','HEAD'],text=True).strip()
    dirty=subprocess.check_output(['git','-C',str(source),'status','--porcelain','--untracked-files=no'],text=True).strip()
    if actual != REVISION or dirty: p.error('Existing Dawn checkout does not match the clean pinned revision')
    if sys.platform not in ('darwin','linux'): p.error('Native bootstrap supports macOS or Linux')
    mac=sys.platform=='darwin'
    run(['cmake','-S',source,'-B',build,'-G','Ninja','-DCMAKE_BUILD_TYPE=Release',
         f'-DCMAKE_INSTALL_PREFIX={install}',f'-DCMAKE_C_COMPILER={a.cc}',f'-DCMAKE_CXX_COMPILER={a.cxx}',
         '-DDAWN_FETCH_DEPENDENCIES=ON','-DDAWN_BUILD_MONOLITHIC_LIBRARY=STATIC','-DDAWN_ENABLE_INSTALL=ON',
         '-DDAWN_BUILD_SAMPLES=OFF','-DDAWN_BUILD_TESTS=OFF','-DDAWN_BUILD_PROTOBUF=OFF',
         '-DDAWN_USE_GLFW=OFF','-DDAWN_ENABLE_DESKTOP_GL=OFF','-DDAWN_USE_X11=OFF','-DDAWN_USE_WAYLAND=OFF',
         f'-DDAWN_ENABLE_METAL={"ON" if mac else "OFF"}',
         f'-DDAWN_ENABLE_VULKAN={"OFF" if mac else "ON"}','-DDAWN_ENABLE_OPENGLES=OFF',
         '-DTINT_BUILD_TESTS=OFF','-DTINT_BUILD_CMD_TOOLS=OFF','-DTINT_BUILD_GLSL_WRITER=OFF',
         '-DTINT_BUILD_GLSL_VALIDATOR=OFF','-DTINT_BUILD_IR_BINARY=OFF',
         '-DTINT_BUILD_HLSL_WRITER=OFF','-DTINT_BUILD_SPV_READER=OFF'])
    run(['cmake','--build',build,'--parallel',a.jobs])
    run(['cmake','--install',build])
    print('Dawn installed:',install)


if __name__=='__main__': main()
