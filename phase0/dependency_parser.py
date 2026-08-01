#!/usr/bin/env python3
"""
KAVACH Phase 1 - Dependency File Parser
Scans source code repository for dependency files
and extracts package names and versions.
Author: Neena Tom | University of Adelaide
"""

import os
import json
import re
import xml.etree.ElementTree as ET


def find_dependency_files(repo_path):
    dep_files = {
        "package_json": [],
        "requirements_txt": [],
        "go_mod": [],
        "pom_xml": [],
        "dockerfile": [],
        "shell_scripts": [],
    }
    for root, dirs, files in os.walk(repo_path):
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
            elif fname_lower == "dockerfile" or fname_lower.startswith("dockerfile."):
                dep_files["dockerfile"].append(filepath)
            elif filename.endswith(".sh"):
                dep_files["shell_scripts"].append(filepath)
    return dep_files


def parse_package_json(filepath):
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
    except:
        pass
    return packages


def parse_requirements_txt(filepath):
    packages = []
    try:
        with open(filepath, "r", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                match = re.match(
                    r'^([a-zA-Z0-9_\-\.]+)\s*[>=<!~]*\s*([0-9][0-9a-zA-Z.\-]*)?',
                    line
                )
                if match:
                    packages.append({
                        "package": match.group(1),
                        "version": match.group(2) or "unknown",
                        "ecosystem": "pip",
                        "source_file": filepath,
                    })
    except:
        pass
    return packages


def parse_go_mod(filepath):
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
    except:
        pass
    return packages


def parse_pom_xml(filepath):
    packages = []
    try:
        tree = ET.parse(filepath)
        root = tree.getroot()
        ns = root.tag.split("}")[0] + "}" if "}" in root.tag else ""
        for dep in root.iter(f"{ns}dependency"):
            group_id = dep.find(f"{ns}groupId")
            artifact_id = dep.find(f"{ns}artifactId")
            version = dep.find(f"{ns}version")
            if artifact_id is not None:
                packages.append({
                    "package": artifact_id.text or "",
                    "group": group_id.text if group_id is not None else "",
                    "version": version.text if version is not None else "unknown",
                    "ecosystem": "maven",
                    "source_file": filepath,
                })
    except:
        pass
    return packages


def parse_dockerfile(filepath):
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
    except:
        pass
    return images


def scan_shell_scripts(shell_files):
    findings = []
    dangerous_patterns = [
        (r'eval\s+', "CWE-78", "Command injection via eval"),
        (r'curl.*\|\s*bash', "CWE-494", "RCE via curl pipe"),
        (r'wget.*\|\s*bash', "CWE-494", "RCE via wget pipe"),
        (r'chmod\s+777', "CWE-732", "Overly permissive file permissions"),
        (r'password\s*=\s*["\'][^"\']+["\']', "CWE-798", "Hardcoded password"),
        (r'secret\s*=\s*["\'][^"\']+["\']', "CWE-798", "Hardcoded secret"),
        (r'http://', "CWE-319", "Cleartext HTTP transmission"),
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
        except:
            pass
    return findings


def run_dependency_scan(repo_path):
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
        print(f"  npm: {len(pkgs)} packages from {os.path.basename(os.path.dirname(filepath))}")

    for filepath in dep_files["requirements_txt"]:
        pkgs = parse_requirements_txt(filepath)
        all_packages.extend(pkgs)
        print(f"  pip: {len(pkgs)} packages from {os.path.basename(os.path.dirname(filepath))}")

    for filepath in dep_files["go_mod"]:
        pkgs = parse_go_mod(filepath)
        all_packages.extend(pkgs)
        print(f"  go: {len(pkgs)} modules from {os.path.basename(os.path.dirname(filepath))}")

    for filepath in dep_files["pom_xml"]:
        pkgs = parse_pom_xml(filepath)
        all_packages.extend(pkgs)
        print(f"  maven: {len(pkgs)} deps from {os.path.basename(os.path.dirname(filepath))}")

    for filepath in dep_files["dockerfile"]:
        imgs = parse_dockerfile(filepath)
        all_packages.extend(imgs)
        print(f"  docker: {len(imgs)} images from {os.path.basename(os.path.dirname(filepath))}")

    shell_findings = scan_shell_scripts(dep_files["shell_scripts"])
    print(f"\nShell script findings : {len(shell_findings)}")
    print(f"Total packages found  : {len(all_packages)}")

    return all_packages, shell_findings, dep_files


if __name__ == "__main__":
    repo_path = "/home/kali/kavach/microservices-demo"
    packages, shell_findings, dep_files = run_dependency_scan(repo_path)

    output = {
        "repository": "online_boutique",
        "repo_path": repo_path,
        "total_packages": len(packages),
        "packages": packages,
        "shell_findings": shell_findings,
        "file_counts": {k: len(v) for k, v in dep_files.items()},
    }

    os.makedirs("/home/kali/kavach/data/raw", exist_ok=True)
    with open("/home/kali/kavach/data/raw/dependency_scan.json", "w") as f:
        json.dump(output, f, indent=2)

    print(f"\nSaved to /home/kali/kavach/data/raw/dependency_scan.json")
                                                                                    
