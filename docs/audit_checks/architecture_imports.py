"""Count distinct importing modules per directed product edge (absolute AST imports)."""
import ast
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / 'backend' / 'src'
PRODUCTS = ('vs_router', 'vs_master', 'vs_portal')


def main():
    edges = defaultdict(set)
    for src in PRODUCTS:
        for path in sorted((ROOT / src).rglob('*.py')):
            tree = ast.parse(path.read_text(encoding='utf-8-sig'))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [name.name for name in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    names = [node.module or '']
                else:
                    continue
                for name in names:
                    dst = name.split('.')[0]
                    if dst != src and dst in PRODUCTS:
                        edges[src, dst].add(path)
    for src in PRODUCTS:
        for dst in PRODUCTS:
            if src != dst:
                print(f'{src} -> {dst}: {len(edges[src, dst])}')


if __name__ == '__main__':
    main()
