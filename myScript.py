import os
import sys
import errno
import stat
import gzip
import shutil
import sqlite3
import threading
from datetime import datetime
from fuse import FUSE, FuseOSError, Operations


HOT_THRESHOLD  = 3    # files accessed >= this many times → promoted to hot
COLD_THRESHOLD = 1    # files accessed <= this many times → demoted to cold
CHECK_INTERVAL = 60   # seconds between hot/cold reorganization checks




def init_db(db_path):
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS access_log (
            filename    TEXT PRIMARY KEY,
            count       INTEGER DEFAULT 0,
            zone        TEXT DEFAULT 'hot',
            last_access TEXT
        )
    """)
    conn.commit()
    return conn


def record_access(conn, lock, filename):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with lock:
        conn.execute("""
            INSERT INTO access_log (filename, count, last_access)
            VALUES (?, 1, ?)
            ON CONFLICT(filename) DO UPDATE
            SET count = count + 1, last_access = ?
        """, (filename, now, now))
        conn.commit()


def get_count(conn, lock, filename):
    with lock:
        row = conn.execute(
            "SELECT count FROM access_log WHERE filename = ?", (filename,)
        ).fetchone()
    return row[0] if row else 0


def set_zone(conn, lock, filename, zone):
    with lock:
        conn.execute(
            "UPDATE access_log SET zone = ? WHERE filename = ?", (zone, filename)
        )
        conn.commit()




class SelfOrganizingSmartFS(Operations):

    def __init__(self, root):
        self.root     = os.path.realpath(root)
        self.db_path  = os.path.join(self.root, '.access_log.db')
        self.db_lock  = threading.Lock()
        self.conn     = init_db(self.db_path)

        self.categories = {
            'Images':    ['.jpg', '.jpeg', '.png', '.gif', '.svg', '.webp'],
            'Documents': ['.pdf', '.docx', '.txt', '.csv', '.xlsx', '.pptx'],
            'Code':      ['.py', '.c', '.cpp', '.js', '.sh', '.java', '.html'],
            'Media':     ['.mp3', '.mp4', '.mkv', '.avi', '.wav', '.flac'],
        }

        self._prepare_folders()

        # start background daemon thread for hot/cold reorganization
        t = threading.Thread(target=self._reorganize_loop, daemon=True)
        t.start()

    # ── folder setup ──────────────────────────────────────────────────────────

    def _prepare_folders(self):
        for folder in list(self.categories.keys()) + ['Other']:
            os.makedirs(os.path.join(self.root, folder), exist_ok=True)

    # ── path helpers ──────────────────────────────────────────────────────────

    def _get_category(self, filename):
        ext = os.path.splitext(filename)[1].lower()
        for folder, exts in self.categories.items():
            if ext in exts:
                return folder
        return 'Other'

    def _full_path(self, partial):
        partial = partial.lstrip('/')
        return os.path.join(self.root, partial)

    def _resolve_path(self, path):
        """Find where a file actually lives, searching all category subfolders."""
        full = self._full_path(path)
        if os.path.exists(full):
            return full
        filename = os.path.basename(path)
        for folder in list(self.categories.keys()) + ['Other']:
            candidate = os.path.join(self.root, folder, filename)
            if os.path.exists(candidate):
                return candidate
            gz_candidate = candidate + '.gz'
            if os.path.exists(gz_candidate):
                return gz_candidate
        return full

    

    def _demote(self, filepath):
        """Compress file and add .gz extension (cold zone)."""
        gz_path = filepath + '.gz'
        try:
            with open(filepath, 'rb') as f_in, gzip.open(gz_path, 'wb') as f_out:
                shutil.copyfileobj(f_in, f_out)
            os.remove(filepath)
            name = os.path.basename(filepath)
            set_zone(self.conn, self.db_lock, name, 'cold')
            print(f"[cold]  compressed  {name}")
        except Exception as e:
            print(f"[cold]  error: {e}")

    def _promote(self, gz_path):
        """Decompress .gz file back to original (hot zone)."""
        original_path = gz_path[:-3]
        try:
            with gzip.open(gz_path, 'rb') as f_in, open(original_path, 'wb') as f_out:
                shutil.copyfileobj(f_in, f_out)
            os.remove(gz_path)
            name = os.path.basename(original_path)
            set_zone(self.conn, self.db_lock, name, 'hot')
            print(f"[hot]   promoted    {name}")
        except Exception as e:
            print(f"[hot]   error: {e}")

    def _reorganize_loop(self):
        """Background thread — runs every CHECK_INTERVAL seconds."""
        import time
        while True:
            time.sleep(CHECK_INTERVAL)
            self._run_reorganize()

    def _run_reorganize(self):
        print(f"[daemon] check at {datetime.now().strftime('%H:%M:%S')} ...")
        with self.db_lock:
            rows = self.conn.execute(
                "SELECT filename, count, zone FROM access_log"
            ).fetchall()

        for filename, count, zone in rows:
            for folder in list(self.categories.keys()) + ['Other']:
                hot_path = os.path.join(self.root, folder, filename)
                gz_path  = hot_path + '.gz'

                if os.path.exists(hot_path) and count <= COLD_THRESHOLD:
                    self._demote(hot_path)

                elif os.path.exists(gz_path) and count >= HOT_THRESHOLD:
                    self._promote(gz_path)

    

    def getattr(self, path, fh=None):
        full_path = self._resolve_path(path)
        try:
            st = os.lstat(full_path)
            return {key: getattr(st, key) for key in (
                'st_atime', 'st_ctime', 'st_gid', 'st_mode',
                'st_mtime', 'st_nlink', 'st_size', 'st_uid'
            )}
        except OSError:
            raise FuseOSError(errno.ENOENT)

    def readdir(self, path, fh):
        full_path = self._full_path(path)
        yield '.'
        yield '..'
        if os.path.isdir(full_path):
            for entry in os.listdir(full_path):
                if entry == '.access_log.db':
                    continue
                yield entry

    def create(self, path, mode, fi=None):
        filename = os.path.basename(path)
        category = self._get_category(filename)
        new_path = os.path.join(self.root, category, filename)
        print(f"[create] {filename} → {category}/")
        record_access(self.conn, self.db_lock, filename)
        return os.open(new_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)

    def open(self, path, flags):
        full_path = self._resolve_path(path)
        filename  = os.path.basename(path)

        # if file is cold (compressed), promote it on access
        if full_path.endswith('.gz') and os.path.exists(full_path):
            self._promote(full_path)
            full_path = full_path[:-3]

        record_access(self.conn, self.db_lock, filename)
        return os.open(full_path, flags)

    def read(self, path, length, offset, fh):
        os.lseek(fh, offset, os.SEEK_SET)
        return os.read(fh, length)

    def write(self, path, buf, offset, fh):
        os.lseek(fh, offset, os.SEEK_SET)
        return os.write(fh, buf)

    def truncate(self, path, length, fh=None):
        full_path = self._resolve_path(path)
        with open(full_path, 'r+b') as f:
            f.truncate(length)

    def unlink(self, path):
        full_path = self._resolve_path(path)
        os.unlink(full_path)

    def rename(self, old, new):
        old_path = self._resolve_path(old)
        new_name = os.path.basename(new)
        category = self._get_category(new_name)
        new_path = os.path.join(self.root, category, new_name)
        os.rename(old_path, new_path)
        print(f"[rename] {os.path.basename(old)} → {category}/{new_name}")

    def release(self, path, fh):
        return os.close(fh)

    def chmod(self, path, mode):
        return os.chmod(self._resolve_path(path), mode)

    def chown(self, path, uid, gid):
        return os.chown(self._resolve_path(path), uid, gid)

    def utimens(self, path, times=None):
        return os.utime(self._resolve_path(path), times)

    def statfs(self, path):
        stv = os.statvfs(self._full_path(path))
        return {key: getattr(stv, key) for key in (
            'f_bavail', 'f_bfree', 'f_blocks', 'f_bsize',
            'f_favail', 'f_ffree', 'f_files', 'f_flag',
            'f_frsize', 'f_namemax'
        )}

    def flush(self, path, fh):
        return os.fsync(fh)

    def fsync(self, path, fdatasync, fh):
        return os.fsync(fh)




if __name__ == '__main__':
    if len(sys.argv) != 3:
        print('Usage:   python3 my_script.py <source_dir> <mount_point>')
        print('Example:')
        print('  mkdir -p ~/data ~/mnt')
        print('  python3 my_script.py ~/data ~/mnt')
        sys.exit(1)

    source, mount = sys.argv[1], sys.argv[2]

    for d, label in [(source, 'source'), (mount, 'mount point')]:
        if not os.path.isdir(d):
            print(f"Error: {label} '{d}' does not exist. Create it first.")
            sys.exit(1)

    print(f"\n  Self-Organizing Smart File System")
    print(f"  ──────────────────────────────────")
    print(f"  Backing store : {os.path.realpath(source)}")
    print(f"  Mount point   : {os.path.realpath(mount)}")
    print(f"  Hot threshold : >= {HOT_THRESHOLD} accesses  → fast, uncompressed")
    print(f"  Cold threshold: <= {COLD_THRESHOLD} accesses  → compressed with gzip")
    print(f"  Daemon check  : every {CHECK_INTERVAL}s")
    print(f"  Press Ctrl+C to unmount\n")

    FUSE(
        SelfOrganizingSmartFS(source),
        mount,
        nothreads=False,
        foreground=True,
        allow_other=False,
    )
