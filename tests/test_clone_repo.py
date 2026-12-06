import tempfile
import unittest
from pathlib import Path

from git import Repo

from src.clone_repo import clone_repo, list_source_files


class CloneRepoTests(unittest.TestCase):
    def test_clones_local_repository_and_lists_only_supported_source_extensions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            target = root / "clone"
            source.mkdir()
            repo = Repo.init(source)
            (source / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
            (source / "header.h").write_text("int main(void);\n", encoding="utf-8")
            (source / "unit.cpp").write_text("int f(){return 1;}\n", encoding="utf-8")
            (source / "readme.md").write_text("read me\n", encoding="utf-8")
            with repo.config_writer() as config:
                config.set_value("user", "name", "Test")
                config.set_value("user", "email", "test@example.invalid")
            repo.index.add(["main.c", "header.h", "unit.cpp", "readme.md"])
            repo.index.commit("fixture")

            cloned = clone_repo(str(source), target)
            files = list_source_files(cloned)
            self.assertTrue((target / ".git").exists())

        self.assertEqual(files, ["header.h", "main.c", "unit.cpp"])


if __name__ == "__main__":
    unittest.main()
