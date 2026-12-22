"""What an nmap command line actually does, for the policy engine.

Two consumers. `nmap_command_profile` reads the nmap calls in any command template or command line and reports the
risk tags they carry, so the classifier in `risk.py` does not have to guess from substrings: script expressions
are evaluated the way nmap evaluates them (`ssh-*`, `not safe`, `intrusive` and `all` all select brute-force
scripts without naming one), and quoting tricks are gone because the command is tokenised first.
`agent_nmap_arguments` is the gate for arguments an MCP client supplies: an allow-list of options, because nmap
accepts any unambiguous abbreviation of a long option (with one dash or two) and has many ways to read or write
files, and a deny-list would have to know all of them.
"""
from __future__ import annotations

import re
import shlex
from typing import Dict, List, NamedTuple, Optional, Set, Tuple

# Scripts that guess credentials, run commands on or exploit the target, change something on it or can take it down,
# with all their nmap categories (from nmap's script.db; an expression may combine any of them).
_RISKY_SCRIPTS = {
    "credential_bruteforce": (
        ("auth brute", (
            "dicom-brute"
        )),
        ("auth discovery intrusive", (
            "http-default-accounts"
        )),
        ("brute external intrusive", (
            "http-proxy-brute"
        )),
        ("brute intrusive", (
            "afp-brute ajp-brute backorifice-brute cassandra-brute cics-enum cics-user-brute cics-user-enum "
            "citrix-brute-xml cvs-brute cvs-brute-repository deluge-rpc-brute domcon-brute dpap-brute "
            "drda-brute ftp-brute http-brute http-form-brute http-joomla-brute http-wordpress-brute iax2-brute "
            "imap-brute impress-remote-discover informix-brute ipmi-brute irc-brute irc-sasl-brute iscsi-brute "
            "ldap-brute lu-enum membase-brute metasploit-msgrpc-brute metasploit-xmlrpc-brute "
            "mikrotik-routeros-brute mmouse-brute mongodb-brute ms-sql-brute mysql-brute mysql-enum "
            "nessus-brute nessus-xmlrpc-brute netbus-brute nexpose-brute nje-node-brute nje-pass-brute "
            "nping-brute omp2-brute openvas-otp-brute oracle-brute oracle-brute-stealth oracle-sid-brute "
            "pcanywhere-brute pgsql-brute pop3-brute redis-brute rexec-brute rlogin-brute rpcap-brute "
            "rsync-brute sip-brute smb-brute smtp-brute snmp-brute socks-brute ssh-brute svn-brute telnet-brute "
            "tso-enum vmauthd-brute vnc-brute vtam-enum xmpp-brute"
        )),
        ("intrusive", (
            "tso-brute"
        )),
    ),
    "exploit_execution": (
        ("auth exploit intrusive", (
            "http-barracuda-dir-traversal"
        )),
        ("auth exploit vuln", (
            "http-vuln-cve2017-5689"
        )),
        ("auth intrusive", (
            "domcon-cmd"
        )),
        ("exploit", (
            "http-coldfusion-subzero"
        )),
        ("exploit intrusive", (
            "jdwp-exec jdwp-inject smb-webexec-exploit"
        )),
        ("exploit intrusive malware vuln", (
            "ftp-proftpd-backdoor ftp-vsftpd-backdoor irc-unrealircd-backdoor"
        )),
        ("exploit intrusive vuln", (
            "afp-path-vuln distcc-cve2004-2687 http-awstatstotals-exec http-axis2-dir-traversal "
            "http-fileupload-exploiter http-litespeed-sourcecode-download http-majordomo2-dir-traversal "
            "http-shellshock http-vuln-cve2006-3392 http-vuln-cve2009-3960 http-vuln-cve2012-1823 "
            "http-vuln-cve2013-7091 http-vuln-cve2014-3704 http-vuln-cve2014-8877 http-vuln-wnr1000-creds "
            "qconn-exec smtp-vuln-cve2010-4344"
        )),
        ("exploit vuln", (
            "clamav-exec http-adobe-coldfusion-apsa1301 http-avaya-ipoffice-users http-dlink-backdoor "
            "http-huawei-hg5xx-vuln http-phpmyadmin-dir-traversal http-tplink-dir-traversal "
            "http-vuln-cve2013-0156 http-vuln-cve2013-6786 supermicro-ipmi-conf"
        )),
        ("intrusive", (
            "mmouse-exec ms-sql-xp-cmdshell smb-psexec ssh-run"
        )),
    ),
    "service_instability": (
        ("broadcast dos intrusive vuln", (
            "broadcast-avahi-dos"
        )),
        ("dos exploit intrusive vuln", (
            "smb-vuln-conficker smb-vuln-cve2009-3103 smb-vuln-ms06-025 smb-vuln-ms07-029 smb-vuln-ms08-067 "
            "smb-vuln-regsvc-dos"
        )),
        ("dos intrusive", (
            "dicom-slowloris http-slowloris ipv6-ra-flood smb-flood"
        )),
        ("fuzzer intrusive", (
            "dicom-store-fuzzer dns-fuzz http-form-fuzzer"
        )),
    ),
    "destructive_write": (
        ("discovery intrusive", (
            "http-put"
        )),
        ("intrusive vuln", (
            "dns-update"
        )),
    ),
}


def _script_index() -> Dict[str, Tuple[Set[str], Set[str]]]:
    index: Dict[str, Tuple[Set[str], Set[str]]] = {}
    for tag, groups in _RISKY_SCRIPTS.items():
        for categories, names in groups:
            for name in names.split():
                known_categories, tags = index.setdefault(name, (set(), set()))
                known_categories.update(categories.split())
                tags.add(tag)
    return index


_SCRIPTS = _script_index()
_SHELL_OPERATORS = re.compile(r"[();<>|&]+")
# -T may follow other flags in one word (`-nT5`), and nmap looks at the first character of its value only.
_TIMING = re.compile(r"-[46AFOnrv]*T(.*)", re.DOTALL)
_UNSAFE_SCRIPT_ARG = re.compile(r"(?:^|[\s,{.\"'])unsafe(?=\s|[=,}\"']|$)", re.IGNORECASE)
_COMMAND_SCRIPT_ARG = re.compile(r"(?:^|[\s,{.\"'])(?:cmd|command|exploit|shell|payload)[\"']?\s*=", re.IGNORECASE)
_MIN_PARALLELISM_FLOOD = 100


def split_command(command: str) -> Optional[List[str]]:
    """The command's words with quoting resolved and shell operators as words of their own; None if unbalanced."""
    try:
        lexer = shlex.shlex(str(command or ""), posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:
        return None


def _is_nmap(token: str) -> bool:
    return re.split(r"[/\\]", token)[-1].lower() in {"nmap", "nmap.exe"}


class _Rule:
    """One --script rule, parsed with nmap's own grammar (nse_main.lua, get_chosen_scripts).

    `and` and `or` have the same precedence and group to the right: `a and b or c` is `a and (b or c)`. Keywords and
    categories ignore case, script names do not, and `*` is the only wildcard. A name outside a `not` is matched more
    loosely (any case, with a directory), so that a doubtful spelling counts as selecting the script; inside a `not`
    that would hide one, so there it is matched exactly.
    """

    def __init__(self, text: str):
        self.words = re.findall(r"[()]|[^\s()]+", text)
        self.position = 0
        self.terms: List[str] = []  # the terms that select scripts (not the negated ones)

    def _peek(self) -> str:
        return self.words[self.position].lower() if self.position < len(self.words) else ""

    def parse(self):
        rule = self._expression(False)
        if self._peek():
            raise ValueError("trailing words")
        return rule

    def _expression(self, negated: bool):
        left = self._value(negated)
        operator = self._peek()
        if operator not in {"and", "or"}:
            return left
        self.position += 1
        right = self._expression(negated)
        if operator == "and":
            return lambda name, categories: left(name, categories) and right(name, categories)
        return lambda name, categories: left(name, categories) or right(name, categories)

    def _value(self, negated: bool):
        word = self._peek()
        exact = self.words[self.position] if word else ""
        self.position += 1
        if word == "not":
            inner = self._value(not negated)
            return lambda name, categories: not inner(name, categories)
        if word == "(":
            inner = self._expression(negated)
            if self._peek() != ")":
                raise ValueError("unbalanced parentheses")
            self.position += 1
            return inner
        if word in {"", ")", "and", "or"}:
            raise ValueError("term expected")
        if not negated:
            self.terms.append(word)
        if word in {"true", "all"}:
            return lambda name, categories: True
        if word == "false":
            return lambda name, categories: False
        pattern = exact if negated else re.split(r"[/\\]", word)[-1]
        pattern = pattern[:-4] if pattern.endswith(".nse") else pattern
        glob = re.compile(".*".join(re.escape(part) for part in pattern.split("*")), re.DOTALL)
        return lambda name, categories: word in categories or glob.fullmatch(name) is not None


def script_expression_risks(expression: str) -> Tuple[Set[str], str]:
    """(risk tags of the known scripts the expression selects, the selecting terms as text for pattern matching).

    `vuln` on its own is not tagged although it includes scripts that exploit or crash a vulnerable target: it is the
    stock vulnerability sweep, which Legion ships as a standard action and scan option. Naming those scripts, by name,
    by wildcard or by any other expression, is tagged.
    """
    tags: Set[str] = set()
    terms: List[str] = []
    for text in str(expression or "").split(","):  # nmap splits at commas first, whatever surrounds them
        text = text.strip().lstrip("+").strip()
        if not text:
            continue
        rule = _Rule(text)
        try:
            selects = rule.parse()
        except (ValueError, RecursionError):  # nmap would reject it; if it would not, assume the worst
            return set(_RISKY_SCRIPTS), str(expression or "")
        terms.extend(rule.terms)
        if text.lower() == "vuln":
            continue
        for name, (categories, script_tags) in _SCRIPTS.items():
            if selects(name, categories):
                tags |= script_tags
    return tags, " ".join(terms)


def _leading_number(value: str) -> int:
    """The number nmap reads (C's atoi): `+300` and `300x` are both 300."""
    match = re.match(r"\s*\+?([0-9]+)", value)
    return int(match.group(1)) if match else 0


class NmapProfile(NamedTuple):
    risk_tags: Set[str]
    text: str  # the command with quoting resolved and script expressions reduced to the terms that select scripts


def nmap_command_profile(command: str) -> Optional[NmapProfile]:
    """Risk tags of every nmap call in the command, or None when there is none (or it cannot be tokenised)."""
    words = split_command(command)
    if words is None:
        return None
    # `sh -c "nmap ..."` carries the call inside one word
    expanded: List[str] = []
    for index, word in enumerate(words):
        inner = split_command(word) if index and words[index - 1] in {"-c", "-lc"} else None
        expanded.extend(inner if inner else [word])
    if not any(_is_nmap(word) for word in expanded):
        return None

    tags: Set[str] = set()
    text: List[str] = []
    in_nmap = False
    index = 0
    while index < len(expanded):
        word = expanded[index]
        following = expanded[index + 1] if index + 1 < len(expanded) else ""
        index += 1
        if _SHELL_OPERATORS.fullmatch(word):
            in_nmap = False
            text.append(word)
            continue
        if _is_nmap(word):
            in_nmap = True
        if not in_nmap or not word.startswith("-"):
            text.append(word)
            continue
        name, separator, value = word.partition("=")
        option = "-" + name.lstrip("-").lower()
        takes_next = not separator
        timing = _TIMING.fullmatch(word)
        if timing:
            speed = timing.group(1) or following
            if speed.startswith("5") or speed.lower() == "insane":
                tags |= {"network_flooding"}
        elif len(option) > 6 and "-min-parallelism".startswith(option):
            if _leading_number(value if separator else following) >= _MIN_PARALLELISM_FLOOD:
                tags |= {"network_flooding"}
        elif option in {"-script", "-scrip", "-scri", "-scr"}:
            expression = value if separator else following
            script_tags, terms = script_expression_risks(expression)
            tags |= script_tags
            text.extend(["--script", terms])
            index += 1 if takes_next and following else 0
            continue
        elif option.startswith("-script-args-f"):
            tags |= {"service_instability"}  # arguments nobody can see from here
        elif option.startswith("-script-a"):
            arguments = value if separator else following
            if _UNSAFE_SCRIPT_ARG.search(arguments):
                tags |= {"service_instability"}
            if _COMMAND_SCRIPT_ARG.search(arguments):
                tags |= {"exploit_execution"}
        text.append(word)
    return NmapProfile(tags, " ".join(text))


# --- arguments supplied by an MCP client -------------------------------------------------------------------------

_AGENT_SHORT_OPTION = re.compile(
    r"-(?:s[ACFLMNOPSTUVWXYZn]{1,8}|P(?:[nN0EPMRD]|[SAUYO][0-9,-]*)|p[\w\-,:*?\[\]]+|T[0-5]|v{1,10}|v[0-9]|d{1,9}|d[0-9]"
    r"|[FnROAr6f])"
)
_AGENT_SHORT_WITH_VALUE = {"-p", "-T", "-e", "-g"}
_AGENT_FLAGS = {
    "--allports", "--badsum", "--defeat-icmp-ratelimit", "--defeat-rst-ratelimit", "--disable-arp-ping",
    "--discovery-ignore-rst", "--fuzzy", "--log-errors", "--no-stylesheet", "--open", "--osscan-guess",
    "--osscan-limit", "--packet-trace", "--privileged", "--randomize-hosts", "--reason", "--resolve-all",
    "--script-trace", "--system-dns", "--traceroute", "--unique", "--unprivileged", "--verbose", "--version-all",
    "--version-light", "--version-trace",
}
_AGENT_OPTIONS = {
    "--data-length", "--dns-servers", "--exclude", "--exclude-ports", "--host-timeout", "--initial-rtt-timeout",
    "--max-hostgroup", "--max-os-tries", "--max-parallelism", "--max-rate", "--max-retries", "--max-rtt-timeout",
    "--max-scan-delay", "--min-hostgroup", "--min-parallelism", "--min-rate", "--min-rtt-timeout", "--mtu",
    "--port-ratio", "--scan-delay", "--scanflags", "--script", "--script-args", "--script-timeout",
    "--source-port", "--stats-every", "--top-ports", "--ttl", "--version-intensity",
}
_TEXT_OPTIONS = {"--dns-servers", "--exclude", "--exclude-ports", "--scanflags", "--script", "--script-args", "-p", "-e"}
_NUMBER = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,6})?(?:ms|s|m|h)?")
_TIMING_VALUE = re.compile(r"[0-5]|paranoid|sneaky|polite|normal|aggressive|insane", re.IGNORECASE)

# Script arguments an MCP client may set. An allow-list: nmap's scripts take some 850 arguments, dozens of which name
# a file to read, write or even run as Lua (`http-put.file`, `http-fetch.destination`, `http-enum.fingerprintfile`,
# `hostmap.prefix`), and a script installed tomorrow brings its own.
_AGENT_SCRIPT_ARGUMENTS = {
    "category", "cmd", "command", "community", "delay", "domain", "domains", "exploit", "keyword", "limit",
    "max-body-size", "max-pipeline", "maxdepth", "maxlist", "maxpagecount", "method", "methods", "mincvss",
    "noblacklist", "pass", "password", "payload", "pipeline", "port", "ports", "protocol", "retries",
    "search-limit", "shell", "short", "showall", "smbdomain", "smbhash", "smbpass", "smbpassword", "smbtype", "smbuser",
    "smbusername", "snmpcommunity", "status", "test-all", "threads", "timeout", "unsafe", "useget", "user", "useragent",
    "username", "version", "withindomain", "withinhost",
}
# These are request paths and names in the scripts that talk HTTP. Elsewhere `path` can be a local folder, and a bare
# `path=` reaches every script, so the script has to be named.
_AGENT_WEB_ARGUMENT = re.compile(
    r"(?:http|ajp)-[a-z0-9-]+\.(?:basepath|host|hostname|path|referer|root|uri|url|url-path|useragent|vhost)|http\.useragent"
)
_AGENT_SCRIPT_FIELD = re.compile(r"([A-Za-z0-9_.-]+)(?:[ \t]*=[ \t]*([^\s,={}\"'\\](?:[^\n\r,={}\"'\\]*))?)?")


def _check_agent_script_arguments(value: str) -> None:
    """nmap separates fields at newlines as well as commas and allows quotes and nested tables. Only the plain form,
    name=value separated by commas, is accepted, so there is no second reading of what a name or a value is."""
    for field in value.split(","):
        field = field.strip(" \t")
        if not field:
            continue
        match = _AGENT_SCRIPT_FIELD.fullmatch(field)
        if match is None:
            raise ValueError(
                f"Invalid nmap script argument '{field[:80]}': an MCP client passes them as name=value separated by "
                "commas, without quotes, braces or line breaks."
            )
        name, argument = match.group(1), match.group(2) or ""
        if _AGENT_WEB_ARGUMENT.fullmatch(name):
            continue
        if name.rsplit(".", 1)[-1] not in _AGENT_SCRIPT_ARGUMENTS:
            raise ValueError(
                f"nmap script argument '{name[:80]}' is not available to an MCP client: it is not one Legion knows to "
                "leave the scanner's files alone. Request paths need the script's name in front (http-enum.basepath). "
                "The operator can start a scan with it."
            )
        if re.search(r"[/\\~]", argument):
            raise ValueError("nmap script arguments that name files are not available to an MCP client.")


def agent_nmap_arguments(raw: str) -> List[str]:
    """Split and check the nmap arguments an MCP client supplied; ValueError names the first one it may not use."""
    try:
        words = shlex.split(str(raw or ""))
    except ValueError as exc:
        raise ValueError(f"Invalid nmap arguments: {exc}") from exc
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if not word.startswith("-"):
            raise ValueError(f"Unexpected nmap argument '{word[:80]}': hosts to scan belong in `targets`.")
        if _AGENT_SHORT_OPTION.fullmatch(word):
            continue
        name, separator, value = word.partition("=")
        if name in _AGENT_FLAGS and not separator:
            continue
        if not (name in _AGENT_OPTIONS or (name in _AGENT_SHORT_WITH_VALUE and not separator)):
            raise ValueError(
                f"nmap option '{name[:80]}' is not available to an MCP client. Options that read or write files, "
                "spoof the source or are abbreviated are refused; use the full option name, or have the operator "
                "start the scan."
            )
        if not separator:
            if index >= len(words):
                raise ValueError(f"nmap option '{name}' needs a value.")
            value = words[index]
            index += 1
        if value.startswith("-") and name != "-p":
            raise ValueError(f"nmap option '{name}' needs a value, not '{value[:80]}'.")
        if name == "-T" and not _TIMING_VALUE.fullmatch(value):
            raise ValueError(f"Invalid nmap timing '{value[:80]}'.")
        if name.startswith("--") and name not in _TEXT_OPTIONS and name != "--port-ratio" and not _NUMBER.fullmatch(value):
            raise ValueError(f"nmap option '{name}' needs a number, not '{value[:80]}'.")
        if name == "--script" and re.search(r"[/\\]", value):
            raise ValueError("nmap scripts are named, not loaded from a path, by an MCP client.")
        if name == "--script-args":
            _check_agent_script_arguments(value)
    return words
