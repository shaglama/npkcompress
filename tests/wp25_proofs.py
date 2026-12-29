#!/usr/bin/env python3
"""WP-25: what is proven about the whole library, without running it (AT-CMP-22).

tests/wp25_session.npk and the command line together contain every function of src/.
In their IR, which npkc writes with --extra-picky=no-wildx, this looks for floating
point and recursion, and in the source for `=>! wild` outside the helpers.

Z3 decides every row of `npkc --obligations`. npkc states them function by function,
for any argument, so many are not theorems, such as `the index is inside the slice`
in a helper whose callers check it. For each row that Z3 does not discharge, the
compiled code keeps its run-time check. tests/open_obligations.json has their number
per function and kind, which may not grow. Division by zero and of the smallest number
have none. --record writes the file anew.

NIKOS has to prove every access behind each entry point of tests/wp25_session.npk and
of the harnesses of the other work packages. An access that it finds unreachable from
all of them is not proven, whatever the verdicts say. tests/nikos_unreached.json has
the number of those per function, which may not grow either. Loads, stores and
divisions count, in code from which a function can still return.

Z3 is $Z3, the one on the PATH or npkmake's. Its version is pinned in nitpick.toml."""

import argparse
import collections
from concurrent.futures import ThreadPoolExecutor
import functools
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
RECORD = ROOT / "tests/open_obligations.json"
UNREACHED = ROOT / "tests/nikos_unreached.json"
HELPERS = {"load_le64", "store_le64", "load_le32", "shift_up", "copy_run", "copy_16"}     # section 2, rule 5
ALWAYS = ("div-zero", "div-min")
SLOW = ("wp09", "wp10", "wp15", "wp16", "brotli_decoder", "wp21", "encode", "brotli_decode_all", "gzip", "zlib", "deflate", "zstd")     # start first
ACCESS = re.compile(r"(?:^ *|= )(?:load|store|[su]div|[su]rem) |@llvm\.mem")
DEAD = 3                                # the status that NIKOS gives a check in unreachable code
FLOAT = re.compile(r"\b(?:half|bfloat|float|double|fp128|x86_fp80|ppc_fp128|f(?:add|sub|mul|div|rem|neg|cmp)|fp(?:to[su]i|ext|trunc)|[su]itofp)\b")
FUNCTION = re.compile(r'^define [^@\n]*@(?:"([^"\n]+)"|([\w.$]+))\((.*?)^\}$', re.M | re.S)
NAME = re.compile(r'@(?:"([^"\n]+)"|([\w.$]+))')


def functions(ll: Path) -> dict[str, str]:
    """Every function of a program, with its body."""
    return {m[1] or m[2]: m[3] for m in FUNCTION.finditer(ll.read_text())}


def calls(code: dict[str, str]) -> dict[str, set[str]]:
    """A function whose address is taken counts as called."""
    return {name: {a or b for a, b in NAME.findall(body)} & code.keys() for name, body in code.items()}


def reached(graph: dict[str, set[str]], roots: list[str]) -> set[str]:
    seen, todo = set(), list(roots)
    while todo:
        name = todo.pop()
        if name not in seen:
            seen.add(name)
            todo += graph[name]
    return seen


def check_code(code: dict[str, str]) -> None:
    floats = [f"{name}: {line.strip()}" for name, body in code.items() for line in body.split("\n") if FLOAT.search(line)]
    assert not floats, "floating point:\n  " + "\n  ".join(floats[:10])
    indirect = [f"{name}: {line.strip()}" for name, body in code.items() for line in body.split("\n") if re.search(r"\b(?:call|invoke)\b[^@(]*%[\w.]+\(", line)]
    assert not indirect, "calls through a pointer, which could hide recursion:\n  " + "\n  ".join(indirect[:10])
    graph = calls(code)
    for name in graph:
        assert name not in reached(graph, list(graph[name])), f"recursion: {name}"


def check_source() -> int:
    """`=>! wild` is in the helpers only. Returns how often."""
    found = 0
    for path in sorted((ROOT / "src").rglob("*.npk")):
        inside = ""
        for number, line in enumerate(path.read_text().split("\n"), 1):
            line = line.split("//")[0]
            inside = m[1] if (m := re.match(r"(?:pub )?func:(\w+)", line)) else inside
            if re.search(r"=>!\s*wild\b", line):
                found += 1
                assert path.name == "bit_io.npk" and inside in HELPERS, f"{path.relative_to(ROOT)}:{number}: `=>! wild` in {inside}"
    return found


# ---- Z3 ----

def solver(pinned: dict) -> tuple[Path, str]:
    cached = Path.home() / f".cache/npkmake-tools/z3/z3-{pinned['z3-version']}-x64-glibc-2.39/bin/z3"
    program = os.environ.get("Z3") or shutil.which("z3") or cached
    assert Path(program).is_file(), "no Z3: set Z3 to the solver's program"
    version = subprocess.run([program, "--version"], check=True, capture_output=True, text=True).stdout
    assert f"version {pinned['z3-version']} " in version, f"{program} is {version.strip()}, not {pinned['z3-version']}"
    digest = hashlib.sha256(Path(program).read_bytes()).hexdigest()
    return Path(program), f"Z3 {pinned['z3-version']} " + ("(the pinned build)" if digest == pinned["z3-sha256"] else f"(another build than the pinned one, SHA-256 {digest[:12]})")


def verdict(program: Path, options: list[str], head: str, query: str) -> str:
    out = subprocess.run([program, *options, "-smt2", "-in"], input=head + query, capture_output=True, text=True).stdout.split()
    assert out and out[0] in ("sat", "unsat", "unknown"), f"Z3 says {' '.join(out)[:300]}"
    return out[0]


def decide(folders: list[Path], library: set[str], pool: ThreadPoolExecutor, ask) -> dict[tuple[str, str], collections.Counter]:
    """(function, kind) -> how many rows got which verdict. A function that is in two programs counts once."""
    rows, jobs, done = [], {}, set()
    for folder in folders:
        by_file = collections.defaultdict(list)
        for line in (folder / "rows.txt").read_text().splitlines():
            file, number, kind, _, _, name, *_ = line.split("\t")
            name = name.removeprefix("@").strip('"')
            if name in library and name not in done:
                by_file[file].append((number, kind, name))
        for file, found in by_file.items():
            done.update(name for _, _, name in found)
            path = folder / f"{file}.smt2"
            head, *queries = path.read_text().split("(push)") if path.exists() else [""]
            for query in queries:       # each has all that its row needs
                goal = re.findall(r":named (o\d+)\)", query)
                assert len(goal) == 1 and query.count("(check-sat)") == 1, f"{path}: a query without its one goal"
                jobs[folder, file, goal[0][1:]] = pool.submit(ask, head, "(push)" + query)
            rows += [(folder, file, *row) for row in found]
    result = collections.defaultdict(collections.Counter)
    for folder, file, number, kind, name in rows:
        job = jobs.get((folder, file, number))
        result[name, kind][job.result() if job else "not stated"] += 1
    return result


def judge(result: dict[tuple[str, str], collections.Counter], record: bool) -> str:
    kinds, opened = collections.defaultdict(collections.Counter), collections.defaultdict(dict)
    for (name, kind), verdicts in sorted(result.items()):
        kinds[kind] += verdicts
        if left := verdicts.total() - verdicts["unsat"]:
            opened[name][kind] = left
    for kind, v in sorted(kinds.items()):
        print(f"  {kind}: {v.total():,} rows, {v['unsat']:,} discharged, {v['sat']:,} not true for every argument, "
              f"{v['unknown']:,} undecided, {v['not stated']:,} that npkc does not state")
        assert kind not in ALWAYS or v["unsat"] == v.total(), f"{kind} has to be discharged: {[n for n, k in opened.items() if kind in k]}"
    if record:
        RECORD.write_text("{\n" + ",\n".join(f"  {json.dumps(name)}: {json.dumps(k)}" for name, k in opened.items()) + "\n}\n")
    known = json.loads(RECORD.read_text())
    more = [f"{name}: {n} {kind}, {known.get(name, {}).get(kind, 0)} recorded" for name, k in opened.items() for kind, n in k.items()
            if n > known.get(name, {}).get(kind, 0)]
    assert not more, "more open rows than tests/open_obligations.json has:\n  " + "\n  ".join(more)
    if known != opened:
        print("  tests/open_obligations.json has more open rows than there are now: write it anew with --record")
    total, left = sum(v.total() for v in kinds.values()), sum(sum(k.values()) for k in opened.values())
    return f"{total - left:,} of {total:,} obligations discharged, the other {left:,} checked at run time"


# ---- NIKOS ----

def prove(keep: Path, job: tuple[Path, str]) -> str:
    ll, entry = job
    done = subprocess.run([ROOT / "scripts/verify_nikos.sh", ll, entry], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                          env={**os.environ, "NIKOS_KEEP": str(keep)})
    return "" if done.returncode == 0 and "The program is SAFE" in done.stdout else f"{entry}: {done.stdout.strip()[-600:]}"


def accesses(body: str, lines: dict[str, int]) -> tuple[str, dict[int, int]]:
    """A name for the function's code, and line -> place of each access in it that the function can return from."""
    code, block, blocks, before, returns = [], "", [], collections.defaultdict(set), set()
    for line in body.split("\n")[1:]:
        if not line.strip() or line.lstrip().startswith("#dbg"):
            continue
        if label := re.match(r'(?:"([^"]+)"|([\w.$]+)):', line):
            block = label[1] or label[2]
        code.append(line)
        blocks.append(block)
        for target in re.findall(r'label %(?:"([^"]+)"|([\w.$]+))', line):
            before[target[0] or target[1]].add(block)
        if line.startswith("  ret "):
            returns.add(block)
    alive, todo = set(returns), list(returns)
    while todo:
        new = before[todo.pop()] - alive
        alive |= new
        todo += new
    found, plain = {}, []
    for place, (line, block) in enumerate(zip(code, blocks)):
        # The numbers of traps and of values that NIKOS does not know differ between programs.
        plain.append(re.sub(r"nikos\.unknown\.\d+|@npk_chain_reset\(i32 \d+\)|, !dbg !\d+|#\d+| *; preds.*", "", line))
        at = re.search(r", !dbg !(\d+)", line)
        # nikos_gate.py makes the cells.
        if at and block in alive and ACCESS.search(line) and "%nikos.cell." not in line:
            found[lines[at[1]]] = place
    return hashlib.sha256("\n".join(plain).encode()).hexdigest(), found


def unreached(keep: Path, library: set[str]) -> tuple[int, dict[str, int]]:
    """How many accesses the library has, and per function those that no harness reaches."""
    places, seen = collections.defaultdict(set), collections.defaultdict(set)
    for ll in keep.glob("*.ll"):
        text = ll.read_text()
        lines = {m[1]: int(m[2]) for m in re.finditer(r"^!(\d+) = !DILocation\(line: (\d+)", text, re.M)}
        code = {name: accesses(m[3], lines) for m in FUNCTION.finditer(text) if (name := m[1] or m[2]) in library}
        for name, (form, found) in code.items():
            places[name, form] |= set(found.values())
        for path in keep.glob(f"{ll.stem}.*.db"):
            db = sqlite3.connect(path)
            for name, line in db.execute("SELECT DISTINCT f.name, s.line FROM checks c JOIN statements s ON s.id = c.statement_id"
                                         " JOIN functions f ON f.id = s.function_id WHERE c.status != ?", (DEAD,)):
                if name in code and line in code[name][1]:
                    seen[name, code[name][0]].add(code[name][1][line])
    # Another program may contain the function in a slightly different form. One form that is reached is enough.
    best = {}
    for (name, form), found in places.items():
        left = len(found - seen[name, form])
        best[name] = min(best.get(name, (left, len(found))), (left, len(found)))
    assert best.keys() == library, f"not in the analyzed programs: {sorted(library - best.keys())}"
    return sum(n for _, n in best.values()), {name: left for name, (left, _) in sorted(best.items()) if left}


def build(folder: Path, program: Path) -> Path:
    subprocess.run([ROOT / "scripts/build.sh", "--ir-only", "-o", folder / program.stem, program], check=True, stdout=subprocess.DEVNULL)
    return folder / program.stem / program.stem


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    parser.add_argument("--record", action="store_true", help="write tests/open_obligations.json and tests/nikos_unreached.json")
    parser.add_argument("--only", choices=("code", "z3", "nikos"))
    args = parser.parse_args()
    wanted = lambda part: args.only in (None, part)     # noqa: E731
    pinned = tomllib.loads((ROOT / "nitpick.toml").read_text())["verify"]
    with tempfile.TemporaryDirectory(prefix="npkcompress-wp25-") as tmp, ThreadPoolExecutor(args.jobs) as pool:
        whole = [ROOT / "tests/wp25_session.npk", ROOT / "src/bin/npkcompress_cli.npk"]
        harnesses = [p for p in sorted((ROOT / "tests").glob("wp*.npk")) if "func:nikos_proof_harness" in p.read_text()] if args.only != "z3" else []
        built = list(pool.map(functools.partial(build, Path(tmp)), whole + harnesses))
        session, cli = built[:2]
        code = [functions(Path(f"{p}.ll")) for p in built]
        modules = {m[1] for p in (ROOT / "src").rglob("*.npk") if (m := re.search(r"^mod:(\w+);", p.read_text(), re.M))} - {"npkcompress_cli", "npkcompress_seed"}
        # `vt` is a table of methods, with which npkc serves a `dyn` that the library does not use.
        library = {name for part in code[:2] for name in part if name.startswith("npk.") and name.split(".")[1] in modules and ".vt." not in name}
        for path in sorted((ROOT / "src").rglob("*.npk")):
            text = path.read_text()
            module = re.search(r"^mod:(\w+);", text, re.M)[1]
            for name in re.findall(r"^(?:pub )?func:(\w+)", text, re.M) if module in modules else ():
                assert any(f.split("<")[0] == f"npk.{module}.{name}" for f in library), f"neither program contains {module}.{name}"

        said = []
        if wanted("code"):
            for part in code[:2]:
                check_code(part)
            casts = check_source()
            seen = set()
            for part, path in zip([code[0], *code[2:]], [whole[0], *harnesses]):
                roots = [name for name in part if re.fullmatch(rf"npk\.{path.stem}\.nikos_\w+", name)]
                assert roots, f"{path.name} has no harness"
                seen |= reached(calls(part), roots)
            assert library <= seen, f"no harness calls {sorted(library - seen)}"
            record = json.loads((ROOT / "tests/nikos_unproven.json").read_text())
            gone = record.keys() - {p.stem for p in [whole[0], *harnesses]}
            assert not gone, f"tests/nikos_unproven.json has {sorted(gone)}, which are no programs with a harness"
            assert not any(entry["unproven"] for entry in record.values()), "tests/nikos_unproven.json has open places"
            said.append(f"{len(library)} functions without floating point or recursion, {casts} wide accesses, all in the helpers, "
                        f"and no function that none of the {len(harnesses) + 1} NIKOS programs calls")
        if wanted("z3"):
            program, name = solver(pinned)
            ask = functools.partial(verdict, program, pinned["z3-options"])
            result = decide([Path(f"{p}.obligations") for p in (session, cli)], library, pool, ask)
            said.append(f"{judge(result, args.record)} ({name})")
        if wanted("nikos"):
            entries = [(Path(f"{program}.ll"), name) for program, part in zip([session, *built[2:]], [code[0], *code[2:]])
                       for name in part if re.fullmatch(r"npk\.wp\w+\.nikos_\w+", name)]
            entries.sort(key=lambda e: next((i for i, s in enumerate(SLOW) if s in e[1]), len(SLOW)))
            keep = Path(tmp) / "nikos"
            keep.mkdir()
            wrong = [w for w in pool.map(functools.partial(prove, keep), entries) if w]
            assert not wrong, "\n".join(wrong)
            total, left = unreached(keep, library)
            if args.record:
                UNREACHED.write_text(json.dumps(left, indent=2) + "\n")
            known = json.loads(UNREACHED.read_text())
            more = [f"{name}: {n}, {known.get(name, 0)} recorded" for name, n in left.items() if n > known.get(name, 0)]
            assert not more, "accesses that no harness reaches, more than tests/nikos_unreached.json has:\n  " + "\n  ".join(more)
            if known != left:
                print("  tests/nikos_unreached.json has more than there are now: write it anew with --record")
            said.append(f"NIKOS finds nothing behind {len(entries)} entry points and reaches {total - sum(left.values()):,} of the library's "
                        f"{total:,} accesses and divisions from them")
    print(f"AT-CMP-22 {'PASS' if args.only is None else 'part'}: " + "; ".join(said))


if __name__ == "__main__":
    main()
