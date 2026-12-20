import hashlib, json, os, shutil, tempfile, unittest, pathlib
import sourcehash as sh

def h(b): return hashlib.sha256(b).hexdigest()

class T(unittest.TestCase):
    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, self.d)
        (self.d/'groups.csv').write_bytes(b'group,n,events\nA,100,12\nB,100,9\n')
        (self.d/'_history').mkdir()
        (self.d/'_history'/'groups.v1.csv').write_bytes(b'group,n,events\nA,100,11\nB,100,9\n')
        (self.d/'other.v2.csv').write_bytes(b'x\n2\n')
        (self.d/'other.v1.csv').write_bytes(b'x\n1\n')
        self.cur = h((self.d/'groups.csv').read_bytes())
        self.old = h((self.d/'_history'/'groups.v1.csv').read_bytes())

    def test_sha256_file(self):
        self.assertEqual(sh.sha256_file(self.d/'groups.csv'), self.cur)

    def test_inventory_sorted_and_versions_grouped(self):
        inv = sh.inventory(self.d)
        self.assertEqual(list(inv['current']), sorted(inv['current']))
        self.assertIn('groups.csv', inv['current'])
        self.assertEqual(inv['versions']['groups.csv'][0]['sha256'], self.old)
        # name.vN: highest N is current, lower ones are history
        self.assertIn('other.csv', inv['current'])
        self.assertEqual(inv['current']['other.csv']['path'], 'other.v2.csv')
        self.assertEqual(inv['versions']['other.csv'][0]['path'], 'other.v1.csv')

    def test_stated_hashes_parsed(self):
        rep = f"Source: groups.csv (SHA-256: {self.cur})\n| file | sha256 |\n|---|---|\n| other.csv | {h(b'zz')[:12]} |\n"
        st = sh.stated_hashes(rep)
        self.assertEqual(st[0], {'file': 'groups.csv', 'sha256': self.cur, 'line': 1})
        self.assertEqual(st[1]['file'], 'other.csv'); self.assertEqual(len(st[1]['sha256']), 12)

    def test_check_ok_stale_mismatch_unverified(self):
        inv = sh.inventory(self.d)
        self.assertEqual(sh.check_source(inv, 'groups.csv', self.cur)['status'], 'OK')
        r = sh.check_source(inv, 'groups.csv', self.old)
        self.assertEqual(r['status'], 'STALE_SOURCE'); self.assertEqual(r['matched_version'], '_history/groups.v1.csv')
        self.assertEqual(sh.check_source(inv, 'groups.csv', h(b'nope'))['status'], 'HASH_MISMATCH')
        self.assertEqual(sh.check_source(inv, 'groups.csv', None)['status'], 'NO_STATED_HASH')
        self.assertEqual(sh.check_source(inv, 'missing.csv', None)['status'], 'UNVERIFIED')
        self.assertEqual(sh.check_source(inv, 'groups.csv', self.cur[:10])['status'], 'OK')
        self.assertTrue(sh.check_source(inv, 'groups.csv', self.cur[:10])['short_hash'])
        self.assertEqual(sh.check_source(inv, 'groups.csv', self.cur[:6])['status'], 'HASH_TOO_SHORT')

    def test_value_stale(self):
        inv = sh.inventory(self.d)
        def events_A(path):
            with open(path) as f: lines = f.read().splitlines()
            for line in lines:
                if line.startswith('A,'): return int(line.split(',')[2])
        r = sh.value_stale(inv, 'groups.csv', 11, events_A, self.d)
        self.assertEqual(r['status'], 'STALE_SOURCE'); self.assertEqual(r['matched_versions'], ['_history/groups.v1.csv'])
        self.assertEqual(sh.value_stale(inv, 'groups.csv', 12, events_A, self.d)['status'], 'CURRENT')
        self.assertEqual(sh.value_stale(inv, 'groups.csv', 99, events_A, self.d)['status'], 'NO_VERSION_MATCH')

    def test_inputs_unchanged_and_deterministic(self):
        a = sh.snapshot(self.d); sh.inventory(self.d); b = sh.snapshot(self.d)
        self.assertEqual(sh.diff_snapshots(a, b), [])
        (self.d/'groups.csv').write_bytes(b'tampered')
        self.assertEqual(sh.diff_snapshots(a, sh.snapshot(self.d)), [{'path': 'groups.csv', 'change': 'modified'}])
        self.assertEqual(json.dumps(sh.inventory(self.d)), json.dumps(sh.inventory(self.d)))

    def test_version_tie_is_ambiguous(self):
        (self.d/'other.v02.csv').write_bytes(b'x\n3\n')
        inv = sh.inventory(self.d)
        self.assertEqual(inv['ambiguous_current']['other.csv'], ['other.v02.csv', 'other.v2.csv'])
        self.assertEqual(sh.check_source(inv, 'other.csv', None)['status'], 'AMBIGUOUS')
        self.assertNotIn('ambiguous_current', sh.inventory(self.d/'_history'))

    def test_tie_regressions_from_codex(self):  # Codex review 2:51 PM
        d = pathlib.Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, d)
        (d/'x.v2.csv').write_text('v\n1\n'); (d/'x.v02.csv').write_text('v\n2\n')
        inv = sh.inventory(d)
        val = lambda p: int(open(p).read().split()[1])
        for claimed in (1, 2):
            r = sh.value_stale(inv, 'x.csv', claimed, val, d)
            self.assertEqual(r['status'], 'AMBIGUOUS'); self.assertEqual(r['candidates'], ['x.v02.csv', 'x.v2.csv'])
        self.assertEqual(sh.check_source(inv, 'x.csv', 'abc')['status'], 'HASH_TOO_SHORT')
        self.assertEqual(sh.check_source(inv, 'x.csv', 'abcdef12')['status'], 'AMBIGUOUS')

    def test_archive_folder_is_history(self):  # v0.6, spec v1.2 A4
        (self.d/'archive').mkdir(); (self.d/'archive'/'groups.v0.csv').write_bytes(b'old\n')
        inv = sh.inventory(self.d)
        self.assertIn('archive/groups.v0.csv', [e['path'] for e in inv['versions']['groups.csv']])
        self.assertNotIn('archive/groups.csv', inv['current'])

    def test_check_bytes(self):
        data = (self.d/'groups.csv').read_bytes()
        inv = sh.inventory(self.d)
        self.assertEqual(sh.check_bytes(data)['status'], 'NO_STATED_HASH')
        self.assertEqual(sh.check_bytes(data, self.cur)['status'], 'OK')
        self.assertEqual(sh.check_bytes(data, self.cur.upper()[:9])['status'], 'OK')
        r = sh.check_bytes(data, self.old, inv['versions']['groups.csv'])
        self.assertEqual((r['status'], r['matched_version']), ('STALE_SOURCE', '_history/groups.v1.csv'))
        self.assertEqual(sh.check_bytes(data, self.old, [self.old])['status'], 'STALE_SOURCE')
        self.assertEqual(sh.check_bytes(data, self.old)['status'], 'HASH_MISMATCH')
        self.assertEqual(sh.check_bytes(data, 'abc')['status'], 'HASH_TOO_SHORT')

    def test_cli_json(self):
        rep_dir = pathlib.Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, rep_dir)
        rep = rep_dir/'rep.md'; rep.write_text(f"groups.csv SHA-256 {self.old}\n")
        out = sh.main([str(self.d), '--report', str(rep)])
        self.assertEqual(out['checks'][0]['status'], 'STALE_SOURCE')

if __name__ == '__main__': unittest.main()
