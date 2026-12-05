import importlib.util
from pathlib import Path
from unittest.mock import patch
import pandas as pd
import pytest

spec=importlib.util.spec_from_file_location('prepare',Path(__file__).resolve().parents[1]/'scripts/prepare_phishvn.py')
prepare=importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)

def test_prepare_retains_time_and_removes_conflicts(tmp_path):
    src=tmp_path/'raw.csv';out=tmp_path/'out.csv'
    pd.DataFrame({'channel':['url']*3,'tier':['gold']*3,
        'url':['example.com','conflict.com','conflict.com'],
        'label':['benign','benign','phishing'],'source':['unit']*3,
        'scenario':['none']*3,'first_seen':['2026-01-01']*3}).to_csv(src,index=False)
    with patch.object(prepare,'SRC',str(src)),patch.object(prepare,'OUT',str(out)),patch('sys.argv',['prepare']):
        prepare.main()
    d=pd.read_csv(out)
    assert d.URL.tolist()==['example.com']
    assert d.first_seen.tolist()==['2026-01-01']

def test_prepare_rejects_unknown_label(tmp_path):
    src=tmp_path/'bad.csv'
    pd.DataFrame({'channel':['url'],'tier':['gold'],'url':['example.com'],'label':['oops']}).to_csv(src,index=False)
    with patch.object(prepare,'SRC',str(src)),patch('sys.argv',['prepare']),pytest.raises(ValueError):
        prepare.main()
