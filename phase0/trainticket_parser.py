#!/usr/bin/env python3
"""
KAVACH Phase 0 - Train Ticket Dependency File Parser

Scans the Train Ticket microservice repository for dependency
files and extracts package names and versions for CVE enrichment.

Train Ticket is a complex Java microservice benchmark with 40+
services covering train booking operations. It uses Maven as the
primary build system with additional npm, pip, and Docker components.

Author      : Neena Tom
University  : University of Adelaide
Supervisor  : Dr Hussain Ahmad
Course      : Master of Cyber Security - Research Project Part B

Usage:
    python3 phase0/trainticket_parser.py

Output:
    data/raw/trainticket_dependency_scan.json
"""

import os
import json
import re
import xml.etree.ElementTree as ET


def find_dependency_files(repo_path):
    """
    Walk the repository directory tree and collect all dependency
    declaration files by type.

    Args:
        repo_path (str): Absolute path to the cloned repository

    Returns:
        dict: Categorised lists of file paths by dependency type
    """
    dep_files = {
        "package_json": [],
        "requirements_txt": [],
        "go_mod": [],
        "pom_xml": [],
        "dockerfile": [],
        "shell_scripts": [],
    }

    for root, dirs, files in os.walk(repo_path):
        # Skip hidden directories like .git
        dirs[:] = [d for d in dirs if not d.startswith('.')]

        for filename in files:
            filepath = os.path.join(root, filename)
            fname_lower = filename.lower()

            if filename == "package.json":
                dep_files["package_json"].append(filepath)
            elif filename == "requirements.txt":
                dep_files["requirements_txt"].append(filepath)
            elif filename == "go.mod":
                dep_files["go_mod"].append(filepath)
            elif filename == "pom.xml":
                dep_files["pom_xml"].append(filepath)
            elif (fname_lower == "dockerfile"
                  or fname_lower.startswith("dockerfile.")):
                dep_files["dockerfile"].append(filepath)
            elif filename.endswith(".sh"):
                dep_files["shell_scripts"].append(filepath)

    return dep_files


def parse_package_json(filepath):
    """
    Parse an npm package.json file and extract package dependencies.

    Args:
        filepath (str): Path to package.json file

    Returns:
        list: Package records with name, version, ecosystem
    """
    packages = []
    try:
        with open(filepath, "r", errors="ignore") as f:
            data = json.load(f)
        for dep_type in ["dependencies", "devDependencies"]:
            for pkg, version in data.get(dep_type, {}).items():
                version_clean = re.sub(r'[^0-9.]', '', version)
                packages.append({
                    "package": pkg,
                    "version": version_clean or version,
                    "ecosystem": "npm",
                    "source_file": filepath,
                })
    except Exception:
        pass
    return packages


def parse_requirements_txt(filepath):
    """
    Parse a Python requirements.txt file and extract pip packages.

    Args:
        filepath (str): Path to requirements.txt file

    Returns:
        list: Package records with name, version, ecosystem
    """
    packages = []
    try:
        with open(filepath, "r", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                match = re.match(
                    r'^([a-zA-Z0-9_\-\.]+)\s*[>=<!~]*\s*'
                    r'([0-9][0-9a-zA-Z.\-]*)?',
                    line
                )
                if match:
                    packages.append({
                        "package": match.group(1),
                        "version": match.group(2) or "unknown",
                        "ecosystem": "pip",
                        "source_file": filepath,
                    })
    except Exception:
        pass
    return packages


def parse_go_mod(filepath):
    """
    Parse a Go go.mod file and extract module dependencies.

    Args:
        filepath (str): Path to go.mod file

    Returns:
        list: Package records with name, version, ecosystem
    """
    packages = []
    try:
        with open(filepath, "r", errors="ignore") as f:
            in_require = False
            for line in f:
                line = line.strip()
                if line.startswith("require ("):
                    in_require = True
                    continue
                if in_require and line == ")":
                    in_require = False
                    continue
                if in_require or line.startswith("require "):
                    parts = line.replace("require ", "").split()
                    if len(parts) >= 2:
                        packages.append({
                            "package": parts[0],
                            "version": parts[1],
                            "ecosystem": "go",
                            "source_file": filepath,
                        })
    except Exception:
        pass
    return packages


def parse_pom_xml(filepath):
    """
    Parse a Maven pom.xml file and extract Java dependencies.

    Train Ticket uses Maven as its primary build system across
    all 40+ services. This parser handles the XML namespace
    variations found across different pom.xml versions.

    Args:
        filepath (str): Path to pom.xml file

    Returns:
        list: Package records with name, group, version, ecosystem
    """
    packages = []
    try:
        tree = ET.parse(filepath)
        root = tree.getroot()
        ns = (root.tag.split("}")[0] + "}"
              if "}" in root.tag else "")

        for dep in root.iter(f"{ns}dependency"):
            group_id = dep.find(f"{ns}groupId")
            artifact_id = dep.find(f"{ns}artifactId")
            version = dep.find(f"{ns}version")

            if artifact_id is not None:
                packages.append({
                    "package": artifact_id.text or "",
                    "group": (group_id.text
                              if group_id is not None else ""),
                    "version": (version.text
                                if version is not None else "unknown"),
                    "ecosystem": "maven",
                    "source_file": filepath,
                })
    except Exception:
        pass
    return packages


def parse_dockerfile(filepath):
    """
    Parse a Dockerfile and extract base image references.

    Args:
        filepath (str): Path to Dockerfile

    Returns:
        list: Image records with name, tag, ecosystem
    """
    images = []
    try:
        with open(filepath, "r", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line.upper().startswith("FROM"):
                    parts = line.split()
                    if len(parts) >= 2:
                        image = parts[1]
                        if ":" in image:
                            name, tag = image.rsplit(":", 1)
                        else:
                            name, tag = image, "latest"
                        images.append({
                            "package": name,
                            "version": tag,
                            "ecosystem": "docker",
                            "source_file": filepath,
                        })
    except Exception:
        pass
    return images


def scan_shell_scripts(shell_files):
    """
    Scan shell scripts for security vulnerability patterns.

    Applies regular expression pattern matching against known
    dangerous coding patterns and maps findings to CWE identifiers.

    Patterns checked:
    - CWE-78:  Command injection via eval
    - CWE-494: Remote code execution via curl/wget pipe
    - CWE-732: Overly permissive file permissions (chmod 777)
    - CWE-798: Hardcoded passwords and secrets
    - CWE-319: Cleartext HTTP transmission

    Args:
        shell_files (list): List of shell script file paths

    Returns:
        list: Security finding records with CWE, severity, location
    """
    findings = []

    dangerous_patterns = [
        (r'eval\s+', "CWE-78",
         "Command injection via eval"),
        (r'curl.*\|\s*bash', "CWE-494",
         "Remote code execution via curl pipe to bash"),
        (r'wget.*\|\s*bash', "CWE-494",
         "Remote code execution via wget pipe to bash"),
        (r'chmod\s+777', "CWE-732",
         "Overly permissive file permissions"),
        (r'password\s*=\s*["\'][^"\']+["\']', "CWE-798",
         "Hardcoded password"),
        (r'secret\s*=\s*["\'][^"\']+["\']', "CWE-798",
         "Hardcoded secret"),
        (r'http://', "CWE-319",
         "Cleartext HTTP transmission"),
    ]

    for filepath in shell_files:
        try:
            with open(filepath, "r", errors="ignore") as f:
                lines = f.readlines()

            for line_num, line in enumerate(lines, 1):
                for pattern, cwe, message in dangerous_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        findings.append({
                            "source_file": filepath,
                            "line_number": line_num,
                            "cwe_tag": cwe,
                            "message": message,
                            "severity": "MEDIUM",
                            "line_content": line.strip()[:100],
                        })
        except Exception:
            pass

    return findings


def run_dependency_scan(repo_path):
    """
    Run the complete Phase 0 dependency scan on the Train Ticket
    repository.

    Args:
        repo_path (str): Absolute path to the cloned repository

    Returns:
        tuple: (all_packages, shell_findings, dep_files)
    """
    print(f"Scanning repository: {repo_path}")
    print("=" * 60)

    dep_files = find_dependency_files(repo_path)

    print("Files found:")
    for ftype, files in dep_files.items():
        print(f"  {ftype}: {len(files)} files")

    all_packages = []

    for filepath in dep_files["package_json"]:
        pkgs = parse_package_json(filepath)
        all_packages.extend(pkgs)
        folder = os.path.basename(os.path.dirname(filepath))
        print(f"  npm: {len(pkgs)} packages from {folder}")

    for filepath in dep_files["requirements_txt"]:
        pkgs = parse_requirements_txt(filepath)
        all_packages.extend(pkgs)
        folder = os.path.basename(os.path.dirname(filepath))
        print(f"  pip: {len(pkgs)} packages from {folder}")

    for filepath in dep_files["go_mod"]:
        pkgs = parse_go_mod(filepath)
        all_packages.extend(pkgs)
        folder = os.path.basename(os.path.dirname(filepath))
        print(f"  go: {len(pkgs)} modules from {folder}")

    for filepath in dep_files["pom_xml"]:
        pkgs = parse_pom_xml(filepath)
        all_packages.extend(pkgs)
        folder = os.path.basename(os.path.dirname(filepath))
        print(f"  maven: {len(pkgs)} deps from {folder}")

    for filepath in dep_files["dockerfile"]:
        imgs = parse_dockerfile(filepath)
        all_packages.extend(imgs)
        folder = os.path.basename(os.path.dirname(filepath))
        print(f"  docker: {len(imgs)} images from {folder}")

    shell_findings = scan_shell_scripts(dep_files["shell_scripts"])

    print(f"\nShell script findings : {len(shell_findings)}")
    print(f"Total packages found  : {len(all_packages)}")

    return all_packages, shell_findings, dep_files


if __name__ == "__main__":
    repo_path = "/home/kali/kavach/train-ticket"

    packages, shell_findings, dep_files = run_dependency_scan(repo_path)

    output = {
        "repository": "train_ticket",
        "repo_path": repo_path,
        "total_packages": len(packages),
        "packages": packages,
        "shell_findings": shell_findings,
        "file_counts": {k: len(v) for k, v in dep_files.items()},
    }

    os.makedirs("/home/kali/kavach/data/raw", exist_ok=True)

    output_path = "/home/kali/kavach/data/raw/trainticket_dependency_scan.json"
    with open(output_path, "w") as f:
        json.dump(output, f, indent=2)

    print(f"\nSaved to {output_path}")
