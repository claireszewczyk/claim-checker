"""Synthetic reproductions of M3 attack classes, independent of sealed bundles."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from claim_checker import check, run, extract
from test_checker import toy, claims, rules


class Regression(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base/'sources'
        self.root.mkdir()
        self.live = self.root/'events.csv'
        self.data = (toy/'sources/events.csv').read_text()
        self.live.write_text(self.data)
        self.report = self.base/'report.md'
        self.text = (toy/'report.md').read_text()

    def probe(self, i=0, fixed=None, **edits):
        return check(claims[i] | edits, fixed or rules, self.root, False)

    def test_G0_G8_clean_and_wrong(self):
        self.assertEqual(self.probe()['status'], 'PASS')
        self.assertEqual(self.probe(1, value='+16.7')['status'], 'PASS')
        self.assertEqual(self.probe(2)['status'], 'REVIEW')
        self.assertEqual(self.probe(value='99.9')['status'], 'MISMATCH')

    def test_A3_G1_label_collision(self):
        for name in ('A ', 'a', 'A\u00a0', '\u200bA', 'A\ufeff'):
            self.live.write_text(self.data.replace('A,1,1', name+',1,1', 1))
            a = self.probe(value='50.0', denominator='2')
            self.assertEqual(a['status'], 'AMBIGUOUS')
            self.assertIn(name, a['conflicting_groups'])
            self.assertEqual(a['evidence'][0]['denominator'], 2)

    def test_G2_malformed_history(self):
        d = self.root/'_history'
        d.mkdir()
        (d/'events.v1.csv').write_text(self.data.replace('A,1,1','A,1,maybe'))
        a = self.probe(value='10.0')
        self.assertEqual(a['status'], 'MISMATCH')
        self.assertIn('history_incomplete', a['warnings'])
        self.assertEqual(a['secondary_triggers'][0]['code'],'HISTORY_INCOMPLETE')
        self.live.write_text('bad header')
        self.assertEqual(self.probe()['status'], 'UNVERIFIED')

    def test_G3_mixed_versions(self):
        (self.root/'events.v0.csv').write_text(self.data.replace('A,1,0','A,1,1'))
        self.assertEqual(self.probe(value='100.0')['status'], 'AMBIGUOUS')
        exact = {'yield': dict(rules['yield'], file='events.v0.csv')}
        self.assertEqual(self.probe(fixed=exact, value='100.0')['status'], 'PASS')
        plain = {'yield': dict(rules['yield'], exact_file=True)}
        self.assertEqual(self.probe(fixed=plain)['status'], 'PASS')

    def test_G4_empty_arm(self):
        self.live.write_text(self.data.replace('B,1,','B,0,'))
        a = self.probe(2)
        self.assertEqual((a['status'], a['reason'], a['expected']), ('REVIEW','empty check arm','50.0'))
        self.assertEqual(self.probe(2, value='51.0')['status'], 'MISMATCH')

    def test_G5_bare_file(self):
        (self.root/'region').mkdir()
        self.live.rename(self.root/'region/events.csv')
        self.assertEqual(self.probe()['status'], 'UNVERIFIED')

    def test_G6_rules_bom(self):
        config = self.base/'rules.json'
        config.write_text(json.dumps(rules), encoding='utf-8-sig')
        items = run(toy/'report.md', self.root, config, self.base/'bom')
        self.assertEqual(items[0]['status'], 'PASS')
        self.assertEqual(items[0]['rules_sha256'], hashlib.sha256(config.read_bytes()).hexdigest())

    def test_A4_G7_history_locations(self):
        for name in ('archive', '_history', '_versions', 'history', '_history/old'):
            d = self.root/name
            d.mkdir(parents=True, exist_ok=True)
            path = d/'events.v1.csv'
            path.write_text(self.data.replace('A,1,0','A,1,1'))
            expected = 'MISMATCH' if name.endswith('/old') else 'STALE_SOURCE'
            self.assertEqual(self.probe(value='100.0')['status'], expected)
            path.unlink()

    def test_A1_A2_markdown(self):
        self.report.write_text('A | B\n'+self.text+'<!-- | hidden | 0 | -->\n')
        self.assertEqual(extract(self.report), claims)
        self.report.write_text(self.text+'| broken | 9 |\n')
        with self.assertRaises(ValueError):
            extract(self.report)

    def test_A5_duplicates(self):
        self.live.write_text(self.data+self.data.split('\n',1)[1])
        self.assertIn('denominator',self.probe()['reason'])

    def test_A6_leading_zero(self):
        self.assertEqual(self.probe(value='066.7')['status'],'PASS')

    def test_A7_duplicate_id(self):
        self.report.write_text(self.text+'\n'+self.text.replace('66.7','10.0'))
        items=run(self.report,self.root,toy/'rules.json',self.base/'duplicate')
        self.assertEqual([items[i]['status'] for i in (0,3)], ['AMBIGUOUS','MISMATCH'])

    def test_A8_pin(self):
        config = self.base/'rules.json'
        config.write_text(json.dumps({'yield':dict(rules['yield'],rule='all')}))
        self.report = self.base/'claims.json'
        self.report.write_text(json.dumps([dict(claims[0],rule='all',value='50.0',denominator='4')]))
        digest=hashlib.sha256(config.read_bytes()).hexdigest()
        prereg=hashlib.sha256((toy/'rules.json').read_bytes()).hexdigest()
        for pin, expected in [(digest,'PASS'),(prereg,'UNVERIFIED')]:
            out=self.base/pin
            a=run(self.report,self.root,config,out,pin)[0]
            self.assertEqual(a['status'],expected)
            for file in ('audit.json','verdict.md'):
                self.assertIn(digest,(out/file).read_text())

    def test_F10_labels(self):
        for edits in ({},dict(group='B'),dict(comparison='A'),dict(group='B',comparison='A')):
            self.assertEqual(self.probe(1,value='+16.7',**edits)['status'],'MISMATCH' if edits else 'PASS')

    def test_Gemini_G1_duplicate_header(self):
        self.live.write_text(self.data.replace('eligible,hit','hit,hit'))
        self.assertEqual(self.probe()['status'], 'UNVERIFIED')

    def test_Gemini_G2_unicode_minus(self):
        self.report.write_text(self.text.replace('-', '−'))
        records = run(self.report, self.root, toy/'rules.json', self.base/'minus')
        self.assertEqual([a['status'] for a in records], ['PASS','AMBIGUOUS','REVIEW'])
        self.assertEqual(records[1]['reason'], 'NON_ASCII_MINUS')
        self.assertEqual(records[1]['claim']['value'], '−16.7')

    def test_Gemini_G3_report_padding(self):
        self.report.write_text(self.text.replace('| A |','|  A  |'))
        self.assertEqual(extract(self.report), claims)

    def test_Gemini_G4_source_padding(self):
        self.live.write_text(self.data.replace('A,1,1','A,1, 1'))
        self.assertEqual(self.probe()['status'],'UNVERIFIED')

    def test_Gemini_G5_empty_table(self):
        self.live.write_text('group,eligible,hit\n')
        self.assertEqual(self.probe()['status'],'UNVERIFIED')

    def test_Gemini_G6_utf8_bom(self):
        self.report.write_text(self.text, encoding='utf-8-sig')
        self.assertEqual(extract(self.report),claims)

    def test_exact_resolution(self):
        fixed = {'yield':dict(rules['yield'],exact_file=True)}
        self.live.rename(self.root/'events.v0.csv')
        self.assertEqual(self.probe(fixed=fixed)['status'],'UNVERIFIED')
        self.live.write_text(self.data.replace('A,1,0','A,1,1'))
        r = self.probe(fixed=fixed)
        self.assertEqual(r['status'],'MISMATCH')
        self.assertEqual([e['path'] for e in r['alternatives']], ['events.v0.csv'])

    def test_rules_prefix(self):
        config = toy/'rules.json'
        digest = hashlib.sha256(config.read_bytes()).hexdigest()
        for pin, status in [(digest[:8].upper(), 'PASS'), ('00000000', 'UNVERIFIED')]:
            records = run(toy/'report.md',self.root,config,self.base/pin,pin)
            self.assertEqual([r['status'] for r in records], [status,'MISMATCH','REVIEW'])
        for pin in ('1234567','m'*64,'a'*65):
            with self.assertRaises(ValueError):
                run(toy/'report.md', self.root, config, self.base/'invalid',pin)

    def test_F10_wrong_comparison_on_rate(self):
        self.assertEqual(self.probe(comparison='B')['status'],'MISMATCH')
        self.assertEqual(self.probe(group='B')['status'],'MISMATCH')

    def test_F3_non_ascii_digits(self):
        for value in ('６６.７','–66.7','−66.7'):
            self.assertEqual(self.probe(value=value)['status'],'AMBIGUOUS')

    def test_exact_no_nested_fallback(self):
        for name in ('east','west'):
            (self.root/name).mkdir()
            (self.root/name/'events.csv').write_text(self.data)
        self.live.unlink()
        fixed = {'yield':dict(rules['yield'],exact_file=True)}
        self.assertEqual(self.probe(fixed=fixed)['status'],'UNVERIFIED')

    def test_unreadable_history_isolated(self):
        import builtins
        import io
        from unittest.mock import patch
        history = self.root/'archive'
        history.mkdir()
        old = history/'events.csv'
        old.write_text(self.data)
        def guard(fn):
            def guarded(path, *args, **kwargs):
                if str(path) == str(old):
                    raise PermissionError('unreadable archive')
                return fn(path,*args,**kwargs)
            return guarded
        with patch('builtins.open',guard(builtins.open)), patch('io.open',guard(io.open)):
            items = run(toy/'report.md', self.root, toy/'rules.json', self.base/'result')
        self.assertEqual(items[1]['status'],'MISMATCH')
        self.assertIn('history_incomplete',items[1]['warnings'])

    def test_m4_overlap(self):
        # North all 30/50 and earlier eligible 24/40 both equal 60%.
        # Today's eligible calculation is 25/40.
        def north(k):
            return 'group,eligible,hit\n'+''.join(
                f'North,{int(i<40)},{int(i<k or 40<=i<45)}\n' for i in range(50))
        self.live.write_text(north(25))
        archive=self.root/'archive'
        archive.mkdir()
        old=archive/'events.v1.csv'
        old.write_text(north(24))
        config=self.base/'rules.json'
        config.write_text(json.dumps({'yield':dict(rules['yield'],group='North')}))
        for i,digest in enumerate(('',hashlib.sha256(old.read_bytes()).hexdigest())):
            report=self.base/'claims.json'
            report.write_text(json.dumps([dict(claims[0],group='North',rule='all',
                                               denominator='50',value='60.0',sha256=digest)]))
            out=self.base/str(i)
            item=run(report,self.root,config,out)[0]
            self.assertEqual(item['status'],'STALE_SOURCE')
            self.assertEqual(item['expected'],'62.5')
            trigger=item['secondary_triggers'][0]
            self.assertEqual(trigger['code'],'RULE_MISMATCH')
            self.assertEqual(trigger['evidence'],{'claim_rule':'all','fixed_rule':'eligible'})
            self.assertIn('RULE_MISMATCH',(out/'verdict.md').read_text())

    def test_unpinned_visibility(self):
        config=toy/'rules.json'
        pin=hashlib.sha256(config.read_bytes()).hexdigest()
        for suffix,digest in [('open',None),('checked',pin),('bad','badbad99')]:
            out=self.base/suffix
            rows=run(toy/'report.md',self.root,config,out,digest)
            md=(out/'verdict.md').read_text()
            self.assertEqual('rules not independently verified' in md,digest is None)
            self.assertEqual(bool(rows[0].get('unpinned_pass')),digest is None)
            self.assertFalse(any(r.get('unpinned_pass') for r in rows[1:]))
            if digest is None:
                self.assertIn('PASS (UNPINNED',md)
                self.assertIn('UNPINNED',md.split('##')[0])

    def test_secondary_field_combinations(self):
        from itertools import combinations
        d=self.root/'archive'
        d.mkdir()
        (d/'events.v1.csv').write_text(self.data.replace('A,1,0','A,1,1'))
        changes=dict(rule='all',group='Q',comparison='B')
        for n in range(4):
            for fields in combinations(changes, n):
                edits={f:changes[f] for f in fields}
                stale=self.probe(value='100.0',**edits)
                self.assertEqual(stale['status'],'STALE_SOURCE')
                reasons=stale['secondary_triggers']
                self.assertEqual([t['code'] for t in reasons],[f.upper()+'_MISMATCH' for f in fields])
                for field, trigger in zip(fields, reasons):
                    self.assertEqual(trigger['evidence']['fixed_'+field],rules['yield'][field])
                    self.assertEqual(trigger['evidence']['claim_'+field],changes[field])
                current=self.probe(**edits)
                self.assertEqual(current['status'],'MISMATCH' if fields else 'PASS')
                self.assertEqual(current['secondary_triggers'],[])

    def test_multiple_unpinned_passes(self):
        self.report.write_text(self.text.replace('-16.7','+16.7'))
        out=self.base/'both'
        run(self.report, self.root, toy/'rules.json', out)
        sections=(out/'verdict.md').read_text().split('## ')
        self.assertEqual(len(sections),4)
        for part in sections[:3]:
            self.assertIn('UNPINNED',part.splitlines()[0] if part.startswith(('yield','gap')) else part)
        self.assertNotIn('UNPINNED',sections[3])

    def test_cached_parse_with_distinct_digests(self):
        from unittest.mock import patch
        import claim_checker
        report = self.base/'reports.json'
        data = [claims[0],dict(claims[1],sha256='ffffffff'),claims[2]]
        report.write_text(json.dumps(data))
        with patch.object(claim_checker,'parse_source',wraps=claim_checker.parse_source) as parse:
            records=run(report,self.root,toy/'rules.json',self.base/'cached')
        self.assertEqual(parse.call_count,1)
        self.assertEqual([r['hash_status'] for r in records],
                         ['NO_STATED_HASH','HASH_MISMATCH','NO_STATED_HASH'])

    def test_prefix_omits_warnings(self):
        config=toy/'rules.json'
        pin=hashlib.sha256(config.read_bytes()).hexdigest()[:8]
        out=self.base/'prefix'
        records=run(toy/'report.md',self.root,config,out,pin)
        self.assertNotIn('UNPINNED',(out/'verdict.md').read_text())
        self.assertTrue(all(r['rules_hash_status']=='MATCH' for r in records))
