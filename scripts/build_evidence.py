"""Build report figures from actual metadata and stored audit, never invented values."""
from pathlib import Path
import json
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'reports'/'figures'

def main():
    OUT.mkdir(exist_ok=True,parents=True)
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':12,'axes.titlesize':16,
                         'axes.spines.top':False,'axes.spines.right':False})
    d=pd.read_csv(ROOT/'data/processed/features_extracted.csv')
    fig,axes=plt.subplots(1,2,figsize=(12,4.5))
    for ax,col,title in [(axes[0],'split','Số URL trong từng tập'),(axes[1],'Label_encoded','Phân bố nhãn sau làm sạch')]:
        counts=d[col].value_counts().reindex(['train','val','test'] if col=='split' else [0,1])
        bars=ax.bar(['Train','Validation','Test'] if col=='split' else ['Benign (0)','Lớp dương (1)'],counts,color=['#216eb0','#deaa32','#288b8a'][:len(counts)])
        ax.bar_label(bars,labels=[f'{n:,}\n{n/len(d):.2%}' for n in counts],padding=6)
        ax.set_ylim(0,counts.max()*1.24);ax.set_title(title);ax.set_ylabel('Số URL')
    fig.suptitle(f'Dữ liệu hiện hành: {len(d):,} URL',weight='bold');fig.tight_layout();fig.savefig(OUT/'data_split_audit.png',dpi=180);plt.close(fig)
    m=json.loads((ROOT/'models/model_meta.json').read_text(encoding='utf-8'))
    # Final figures require a completed v2 training, not legacy metadata.
    if m.get('pipeline_version')!='2-fold-local-tfidf-group-calibration': return
    names=['Random Forest','XGBoost','SVM','Hybrid']
    v=m['test_metrics_vn']
    fig,ax=plt.subplots(figsize=(11,5.5));x=np.arange(len(names));width=.24
    for j,(key,color) in enumerate([('Precision','#216eb0'),('Recall','#deaa32'),('F1-Score','#288b8a')]):
        bars=ax.bar(x+(j-1)*width,[v[n][key]*100 for n in names],width,label=key,color=color)
        ax.bar_label(bars,fmt='%.1f',padding=3)
    ax.set_xticks(x,names);ax.set_ylim(0,110);ax.set_ylabel('Điểm (%)');ax.set_title('Kết quả riêng trên URL Việt Nam');ax.legend(ncol=3,loc='upper left')
    fig.tight_layout();fig.savefig(OUT/'vn_metrics_comparison.png',dpi=180);plt.close(fig)
    fig,axes=plt.subplots(1,2,figsize=(11,5))
    for ax,metrics,title in [(axes[0],m['test_metrics'],'Toàn bộ test'),(axes[1],v,'Test Việt Nam')]:
        fpr=[metrics[n]['FP']/(metrics[n]['FP']+metrics[n]['TN'])*100 for n in names]
        fnr=[metrics[n]['FN']/(metrics[n]['FN']+metrics[n]['TP'])*100 for n in names]
        x=np.arange(4);ax.bar(x-.18,fpr,.36,label='FPR',color='#216eb0');ax.bar(x+.18,fnr,.36,label='FNR',color='#d36741')
        ax.set_xticks(x,['RF','XGB','SVM','Hybrid']);ax.set_title(title);ax.set_ylabel('Tỷ lệ (%)');ax.legend()
    fig.suptitle('Tỷ lệ cảnh báo nhầm và bỏ sót tại ngưỡng đã chọn');fig.tight_layout();fig.savefig(OUT/'error_rates_comparison.png',dpi=180);plt.close(fig)
    b=ROOT/'reports/csv/benchmark.json'
    if b.exists():
        bench=json.loads(b.read_text());runs=bench['runs'];fig,ax=plt.subplots(figsize=(9,4.5))
        bars=ax.bar([str(r['urls']) for r in runs],[r['seconds'] for r in runs],color='#216eb0');ax.bar_label(bars,fmt='%.3f s',padding=5)
        ax.set_xlabel('Số URL, batch=64');ax.set_ylabel('Giây');ax.set_title('Trích đặc trưng + suy luận ngoại tuyến (warm run)');ax.set_ylim(0,max(r['seconds'] for r in runs)*1.2)
        fig.tight_layout();fig.savefig(OUT/'benchmark.png',dpi=180);plt.close(fig)
    print('Evidence figures generated from audit and current metadata')

if __name__=='__main__':main()
