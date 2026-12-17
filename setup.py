from setuptools import setup

setup(
    name="env-doctor-cli",
    version="1.0.0",
    description="Audit .env against your code and .env.example; scan for hardcoded secrets (redacted). Pure stdlib, CI-ready exit codes.",
    author="Fadhlur Rahman",
    url="https://github.com/boyreceipt-beep/env-doctor-cli",
    py_modules=["env_doctor"],
    python_requires=">=3.8",
    entry_points={"console_scripts": ["env-doctor=env_doctor:main"]},
    license="MIT",
)
