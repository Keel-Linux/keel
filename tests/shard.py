# Copyright (c) 2026 KeelLinux maintainers
"""The unit test files of one CI shard (keel#352)

`python3 tests/shard.py N COUNT` prints the test files of shard N (1 to
COUNT), one per line. Every tests/test_*.py file is in exactly one shard.
The files are put largest first into the shard with the least bytes so
far (the size of a file is a fair measure of its time here), so the
shards take about the same time; the order of the names breaks a tie, so
every run makes the same shards.
"""

import os
import sys

TESTS = os.path.dirname(os.path.abspath(__file__))


def files(where: str = TESTS) -> list[tuple[int, str]]:
    found = []
    for name in sorted(os.listdir(where)):
        if name.startswith("test_") and name.endswith(".py"):
            found.append((os.path.getsize(os.path.join(where, name)), name))
    return found


def shards(found: list[tuple[int, str]], count: int) -> list[list[str]]:
    """`count` lists of names, the largest file first into the lightest"""
    if count < 1:
        raise ValueError("the count of shards is 1 or more")
    loads = [0] * count
    made: list[list[str]] = [[] for _ in range(count)]
    for size, name in sorted(found, key=lambda one: (-one[0], one[1])):
        lightest = min(range(count), key=lambda i: (loads[i], i))
        loads[lightest] += size
        made[lightest].append(name)
    return [sorted(one) for one in made]


def main(argv: list[str]) -> int:
    if len(argv) != 3 or not argv[1].isdigit() or not argv[2].isdigit():
        print("usage: shard.py N COUNT", file=sys.stderr)
        return 2
    index, count = int(argv[1]), int(argv[2])
    if not 1 <= index <= count:
        print("shard.py: N is 1 to COUNT", file=sys.stderr)
        return 2
    for name in shards(files(), count)[index - 1]:
        print(os.path.join("tests", name))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
