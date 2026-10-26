import sys
from pathlib import Path

# Ensure repository root is in sys.path when running script directly
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.filesystem.virtual_fs import list_dir


def test_consistency(tmp_path):
    db = tmp_path / "test.db"
    first = list_dir("/Finance", db_path=db)
    second = list_dir("/Finance", db_path=db)
    assert first == second
    assert len(first) > 0


if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        test_consistency(Path(td))
    print("test_consistency passed!")
