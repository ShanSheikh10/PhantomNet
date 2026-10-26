from pathlib import Path
from app.database.store import DB_PATH, get_dir, save_dir
from app.llm.generator import generate_directory


def list_dir(path: str, db_path: Path | str = DB_PATH) -> list[str]:
    """
    List contents of a directory in the virtual filesystem.
    Checks the store first. If the path is missing, calls the generator,
    saves the result to the store, and returns it.
    """
    cached = get_dir(path, db_path=db_path)
    if cached is not None:
        return cached

    files = generate_directory(path)
    save_dir(path, files, db_path=db_path)
    return files


if __name__ == "__main__":
    print(list_dir("/Finance"))
