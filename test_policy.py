import unittest
from policy import Evidence as E, Finding as F, patch_disposition as p

class PolicyTests(unittest.TestCase):
    def test_patch_support(self): self.assertEqual(p([E('OSV','1','r1',F.SUPPORT),E('VENDOR','2','r1',F.SUPPORT)],'r1'),'SUPPORTED_FOR_REVIEWED_SCOPE')
    def test_patch_dispute(self): self.assertEqual(p([E('OSV','1','r1',F.CONTRADICT),E('VENDOR','2','r1',F.SUPPORT)],'r1'),'DISPUTED')
    def test_patch_refuted(self): self.assertEqual(p([E('OSV','1','r1',F.CONTRADICT)],'r1'),'REFUTED')
    def test_patch_missing(self): self.assertEqual(p([E('VENDOR','1','r1',F.SUPPORT)],'r1'),'INSUFFICIENT')
    def test_patch_duplicates(self): self.assertEqual(p([E('VENDOR','1','r1',F.SUPPORT)]*10,'r1'),'INSUFFICIENT')
    def test_patch_stale(self): self.assertEqual(p([E('OSV','1','r1',F.SUPPORT),E('VENDOR','2','r2',F.SUPPORT)],'r1'),'INSUFFICIENT')
    def test_patch_unknown_veto(self): self.assertEqual(p([E('OSV','1','r1',F.SUPPORT),E('VENDOR','2','r1',F.SUPPORT),E('VENDOR','3','r1',F.UNKNOWN)],'r1'),'INSUFFICIENT')
    def test_patch_unknown_authority(self):
        with self.assertRaises(ValueError): p([E('FAKE','1','r1',F.SUPPORT)],'r1')
    def test_patch_invalid_enum(self):
        with self.assertRaises(ValueError): p([E('OSV','1','r1',F.EXCLUDED)],'r1')
    def test_patch_empty(self): self.assertEqual(p([],'r1'),'INSUFFICIENT')
