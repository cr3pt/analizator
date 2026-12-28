import io
import zipfile

import pytest

from analizator.worker.tasks import vm_powershell, vm_sample


@pytest.mark.parametrize(("script", "method"), [
    ("Invoke-WebRequest -Uri 'https://downloads.example.test/readme.txt' -OutFile readme.txt", "Invoke-WebRequest"),
    ("$x = (New-Object Net.WebClient).DownloadString('https://downloads.example.test/readme.txt')", "DownloadString"),
    ("Start-BitsTransfer -Source 'https://downloads.example.test/readme.txt' -Destination readme.txt", "Start-BitsTransfer"),
    ("iwr 'https://downloads.example.test/readme.txt'", "iwr"),
    ("$c.GetByteArrayAsync('https://downloads.example.test/readme.txt')", "GetByteArrayAsync"),
])
def test_literal_network_source(script, method):
    hits, limited = vm_powershell.network_indicators(script)
    assert hits == [f"line 1: PowerShell network request/download ({method}): https://downloads.example.test/readme.txt"]
    assert not limited


def test_comments_help_strings_and_here_strings_are_not_commands():
    code = """# Invoke-WebRequest https://example.test/ignored
<#
Start-BitsTransfer https://example.test/ignored
#>
Write-Output "Invoke-WebRequest https://example.test/ignored"
$text = @'
Invoke-RestMethod https://example.test/ignored
'@
Get-Command Invoke-WebRequest
$value = "test"
"""
    assert vm_powershell.network_indicators(code) == ([], False)


def test_backtick_line_and_redacted_link():
    code = "# demo\r\nInvoke-WebRequest `\r\n  -Uri 'https://username:secret@downloads.example.test/test?token=secret#secret'"
    hits, _ = vm_powershell.network_indicators(code)
    assert hits == ["line 2: PowerShell network request/download (Invoke-WebRequest): https://downloads.example.test/test"]


def test_dynamic_source_is_not_guessed_and_hits_are_bounded():
    code = ("iwr $unknown; Write-Output 'https://example.test/unrelated'\n") * 12
    hits, limited = vm_powershell.network_indicators(code)
    assert limited and len(hits) == vm_powershell.MAX_HITS
    assert all("source address not resolved" in line for line in hits)
    assert all("example.test" not in line for line in hits)


@pytest.mark.parametrize("documents", [True, False])
def test_archive_dispatch_for_ps1_and_inline_cmd(documents):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("refresh.ps1", "iwr 'https://example.test/release'".encode("utf-16"))
        archive.writestr("check.bat", b"@echo off\r\npowershell.exe -Command \"iwr 'https://example.test/readme'\"")
        archive.writestr("ordinary.txt", b"plain data")
    result = vm_sample.analyse(buf.getvalue(), "static", documents=documents)
    hits = result["result"]["findings"]
    assert any(hit.startswith("#1 PS1: line 1: PowerShell network request/download") and "/release" in hit for hit in hits)
    assert any(hit.startswith("#2 CMD/BAT: line 2: PowerShell network request/download") and "/readme" in hit for hit in hits)
    assert [row["status"] for row in result["members"]] == ["complete", "complete", "read_only"]


def test_proxy_address_is_not_mistaken_for_source():
    code = "Invoke-WebRequest -Uri $dynamic -Proxy 'https://proxy.example.test/'"
    hits, _ = vm_powershell.network_indicators(code)
    assert hits == ["line 1: PowerShell network request/download (Invoke-WebRequest): source address not resolved"]
