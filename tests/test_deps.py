from pqc_scanner.detectors.deps import scan_dependencies


def test_requirements_txt():
    text = "flask==3.0\nrsa==4.9  # signing\necdsa>=0.18\nliboqs-python==0.12.0\n-r other.txt\n"
    f = scan_dependencies("requirements.txt", text)
    assert [(x.algorithm, x.line) for x in f] == [("RSA", 2), ("ECDSA", 3), ("ML-KEM", 4)]
    assert f[0].extra["package"] == "rsa" and f[0].extra["version"] == "==4.9"


def test_requirements_variants_and_normalisation():
    f = scan_dependencies("requirements-dev.txt", "PyCryptodome==3.20\nPython_Jose[cryptography]\n")
    assert {x.extra["package"] for x in f} == {"PyCryptodome", "Python_Jose"}
    assert all(x.confidence == "low" and x.severity == "low" for x in f)


def test_pyproject_dependencies():
    text = '[project]\nname = "x"\ndependencies = [\n  "ecdsa>=0.18",\n  "requests",\n]\n'
    assert [x.algorithm for x in scan_dependencies("pyproject.toml", text)] == ["ECDSA"]


def test_package_json():
    text = '{\n "dependencies": {\n  "node-rsa": "^1.1.1",\n  "@noble/post-quantum": "^0.4.0"\n }\n}'
    f = scan_dependencies("package.json", text)
    assert {(x.algorithm, x.line) for x in f} == {("RSA", 3), ("ML-KEM", 4)}


def test_go_mod_and_bad_json():
    assert scan_dependencies("go.mod", "require github.com/cloudflare/circl v1.5.0\n")[0].algorithm == "ML-KEM"
    assert scan_dependencies("package.json", "{not json") == []
    assert scan_dependencies("README.md", "rsa==4.9") == []
