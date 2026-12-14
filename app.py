import sys, json, csv, os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from threading import Event
from PySide6.QtCore import QThread, Signal, QTimer, QStandardPaths, QSettings
from PySide6.QtGui import QAction, QColor
from PySide6.QtWidgets import *
from engine import test, PORTS, validate_providers, csv_safe

ROOT=Path(getattr(sys,'_MEIPASS',Path(__file__).parent))
def data_path():
    return Path(QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppDataLocation))
class Worker(QThread):
    result=Signal(dict)
    def __init__(self,jobs):
        super().__init__(); self.jobs=jobs; self.stop_event=Event()
    def cancel(self): self.stop_event.set()
    def run(self):
        jobs=iter(self.jobs)
        with ThreadPoolExecutor(max_workers=6) as pool:
            pending=set()
            def submit():
                if self.stop_event.is_set(): return
                job=next(jobs,None)
                if job is not None: pending.add(pool.submit(test,job))
            for _ in range(6): submit()
            while pending:
                done,pending=wait(pending,timeout=.1,return_when=FIRST_COMPLETED)
                for f in done:
                    if not f.cancelled():
                        self.result.emit(f.result())
                    submit()
                if self.stop_event.is_set():
                    for f in pending: f.cancel()

class Window(QMainWindow):
    def __init__(self):
        super().__init__(); self.setWindowTitle('DNSStudio v0.1.1'); self.resize(1250,850)
        data=data_path(); data.mkdir(parents=True,exist_ok=True); self.store=data/'providers.json'
        try:
            self.providers=json.loads((self.store if self.store.exists() else ROOT/'providers.json').read_text(encoding='utf-8'))
            validate_providers(self.providers)
        except (OSError,ValueError,TypeError):
            self.providers=json.loads((ROOT/'providers.json').read_text(encoding='utf-8'))
            QMessageBox.warning(self,'Provider catalog','Saved catalog is invalid; default providers loaded.')
        self.results=[]; self.worker=None
        self.settings=QSettings('A3omrani','DNSStudio'); self.dark=self.settings.value('dark',True,type=bool)
        color=QColor(self.settings.value('accent','#4389df')); self.accent=color.name() if color.isValid() else '#4389df'
        menu=self.menuBar().addMenu('Appearance'); menu.addAction('Dark',lambda:self.theme(True)); menu.addAction('Light',lambda:self.theme(False)); menu.addAction('Accent color',self.pick_color)
        base=QWidget(); self.setCentralWidget(base); layout=QVBoxLayout(base)
        form=QFormLayout(); layout.addLayout(form)
        self.provider=QComboBox(); self.reload(); form.addRow('DNS Provider',self.provider)
        self.fields={}
        for k,label in [('name','Provider name'),('primary','Primary IP / hostname'),('secondary','Secondary IP / hostname'),('sni','TLS server name (SNI)'),('doh','HTTPS endpoint'),('domain','Query domain')]:
            w=QLineEdit(); self.fields[k]=w; form.addRow(label,w); w.textChanged.connect(self.info_update)
        self.fields['domain'].setText('example.com')
        self.proto=QComboBox(); self.proto.addItems(list(PORTS)); form.addRow('Protocol',self.proto)
        self.port=QSpinBox(); self.port.setRange(1,65535); self.port.setValue(53); form.addRow('Port',self.port)
        self.timeout=QDoubleSpinBox(); self.timeout.setRange(.5,60); self.timeout.setValue(5); form.addRow('Timeout (s)',self.timeout)
        self.qtype=QComboBox(); self.qtype.addItems(['A','AAAA','MX','TXT','NS','SOA']); form.addRow('Query type',self.qtype)
        self.proto.currentTextChanged.connect(lambda p:self.port.setValue(PORTS[p])); self.proto.currentTextChanged.connect(self.info_update)
        for w in (self.port,self.timeout): w.valueChanged.connect(self.info_update)
        self.qtype.currentTextChanged.connect(self.info_update)
        row=QHBoxLayout(); layout.addLayout(row)
        for label,fn in [('Save custom provider',self.save_provider),('Delete provider',self.delete_provider),('Import providers',self.import_providers),('Export providers',self.export_providers)]: self.button(row,label,fn)
        self.info=QPlainTextEdit(); self.info.setReadOnly(True); self.info.setMaximumHeight(110); layout.addWidget(self.info); self.button(layout,'Copy test information',lambda:self.copy(self.info.toPlainText()))
        row=QHBoxLayout(); layout.addLayout(row); self.buttons=[]
        for label,mode in [('Quick test','quick'),('Provider scan','provider'),('Full scan','all')]: self.buttons.append(self.button(row,label,lambda checked=False,m=mode:self.start(m)))
        self.stop_button=self.button(row,'Stop scan',self.stop_scan); self.stop_button.setEnabled(False); self.button(row,'Clear results',self.clear); self.button(row,'Copy all results',lambda:self.copy(json.dumps(self.results,indent=2))); self.button(row,'Export results',self.export_results)
        self.table=QTableWidget(0,7); self.table.setHorizontalHeaderLabels(['Provider','Target','Protocol','Port','Status','RCODE','ms']); self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch); self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows); self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); layout.addWidget(self.table)
        self.raw=QPlainTextEdit(); self.raw.setReadOnly(True); layout.addWidget(self.raw); self.button(layout,'Copy selected result / raw DNS',lambda:self.copy(self.raw.toPlainText())); self.table.currentCellChanged.connect(self.show_raw)
        self.provider.currentIndexChanged.connect(self.load_provider); self.load_provider(); self.theme(self.dark)
    def button(self,layout,label,fn):
        b=QPushButton(label); b.clicked.connect(fn); layout.addWidget(b); return b
    def copy(self,s): QApplication.clipboard().setText(s)
    def reload(self):
        self.provider.clear(); self.provider.addItems([p['name'] for p in self.providers]+['Custom DNS Provider'])
    def load_provider(self,*args):
        i=self.provider.currentIndex(); p=self.providers[i] if 0<=i<len(self.providers) else {}
        for k in ('name','primary','secondary','sni','doh'): self.fields[k].setText(p.get(k,''))
        self.info_update()
    def config(self):
        p={k:self.fields[k].text().strip() for k in ('name','primary','secondary','sni','doh')}
        i=self.provider.currentIndex()
        if 0<=i<len(self.providers) and p['name']==self.providers[i]['name']:
            p['protocols']=self.providers[i].get('protocols',list(PORTS))
        return p
    def info_update(self,*args):
        if not hasattr(self,'info'): return
        self.info.setPlainText(f'{self.provider.currentText()} | {self.fields["primary"].text()} | {self.proto.currentText()}:{self.port.value()}\nQuery: {self.fields["domain"].text()} ({self.qtype.currentText()}) | Timeout: {self.timeout.value()} s\nSNI: {self.fields["sni"].text()} | HTTPS: {self.fields["doh"].text()}\nTests a real DNS request. A timeout alone does not prove filtering. TLS certificate verification enabled.')
    def persist(self): self.store.write_text(json.dumps(self.providers,indent=2),encoding='utf-8')
    def save_provider(self):
        p=self.config()
        if not p['name'] or not p['primary']: QMessageBox.warning(self,'Missing fields','Name and primary target required'); return
        p.setdefault('protocols',list(PORTS)); self.providers=[x for x in self.providers if x['name']!=p['name']]+[p]; self.persist(); self.reload(); self.provider.setCurrentText(p['name'])
    def delete_provider(self):
        i=self.provider.currentIndex()
        if 0<=i<len(self.providers): self.providers.pop(i); self.persist(); self.reload()
    def import_providers(self):
        path,_=QFileDialog.getOpenFileName(self,'Import','','JSON (*.json)')
        if not path:return
        try:
            items=json.loads(Path(path).read_text(encoding='utf-8')); validate_providers(items)
            self.providers=items; self.persist(); self.reload()
        except Exception as e: QMessageBox.warning(self,'Invalid provider file',str(e))
    def export_providers(self):
        path,_=QFileDialog.getSaveFileName(self,'Export','providers.json','JSON (*.json)')
        if path: Path(path).write_text(json.dumps(self.providers,indent=2))
    def start(self,mode):
        if self.worker and self.worker.isRunning():return
        jobs=[]
        for p in (self.providers if mode=='all' else [self.config()]):
            protocols=[self.proto.currentText()] if mode=='quick' else p.get('protocols',list(PORTS))
            for host in [p.get('primary'),p.get('secondary')]:
                if not host:continue
                for proto in protocols: jobs.append(dict(provider=p.get('name') or 'Custom',host=host,protocol=proto,port=self.port.value() if mode=='quick' else PORTS[proto],sni=p.get('sni',''),doh=p.get('doh',''),domain=self.fields['domain'].text(),qtype=self.qtype.currentText(),timeout=self.timeout.value()))
        if not jobs: QMessageBox.warning(self,'Missing target','Enter a DNS target');return
        for b in self.buttons:b.setEnabled(False)
        self.stop_button.setEnabled(True); self.worker=Worker(jobs); self.worker.result.connect(self.add_result); self.worker.finished.connect(self.finished); self.worker.start(); self.statusBar().showMessage(f'Running {len(jobs)} tests')
    def stop_scan(self):
        if self.worker and self.worker.isRunning():
            self.worker.cancel(); self.stop_button.setEnabled(False)
            self.statusBar().showMessage('Stopping after active requests…')
    def finished(self):
        for b in self.buttons:b.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.statusBar().showMessage('Scan stopped' if self.worker and self.worker.stop_event.is_set() else 'Scan complete')
    def add_result(self,r):
        self.results.append(r); n=self.table.rowCount(); self.table.insertRow(n)
        for i,k in enumerate(['provider','host','protocol','port','status','rcode','ms']):
            item=QTableWidgetItem(str(r.get(k,''))); self.table.setItem(n,i,item)
            if k=='status':item.setForeground(QColor('#29a36a' if r[k]=='DNS response' else '#e16b58'))
    def show_raw(self,row,*args):
        if 0<=row<len(self.results): self.raw.setPlainText(json.dumps(self.results[row],indent=2))
    def clear(self): self.results.clear(); self.table.setRowCount(0); self.raw.clear()
    def export_results(self):
        path,_=QFileDialog.getSaveFileName(self,'Export','results.json','JSON (*.json);;CSV (*.csv);;Text (*.txt)')
        if not path:return
        if path.endswith('.csv'):
            keys=sorted({k for r in self.results for k in r})
            with open(path,'w',newline='',encoding='utf-8') as f: w=csv.DictWriter(f,fieldnames=keys); w.writeheader(); w.writerows({k:csv_safe(v) for k,v in r.items()} for r in self.results)
        else:Path(path).write_text(json.dumps(self.results,indent=2),encoding='utf-8')
    def theme(self,dark):
        self.dark=dark; self.settings.setValue('dark',dark); self.settings.setValue('accent',self.accent); self.settings.sync(); bg,fg,field=('#20242c','#f0f3f8','#303640') if dark else ('#f5f6f8','#20242c','#ffffff'); self.setStyleSheet(f'QWidget {{background:{bg};color:{fg};font-size:13px}} QLineEdit,QComboBox,QSpinBox,QDoubleSpinBox,QPlainTextEdit,QTableWidget {{background:{field};padding:4px;selection-background-color:{self.accent}}} QPushButton {{background:{field};border:1px solid {self.accent};padding:7px;border-radius:4px}} QPushButton:disabled {{color:gray}} QHeaderView::section {{background:{field};padding:5px}}')
    def pick_color(self):
        c=QColorDialog.getColor(QColor(self.accent),self)
        if c.isValid():self.accent=c.name();self.theme(self.dark)
    def closeEvent(self,event):
        if self.worker and self.worker.isRunning(): self.stop_scan(); QMessageBox.information(self,'Scan running','Cancellation requested. Close again after active requests finish.');event.ignore()
        else:event.accept()

if __name__=='__main__':
    smoke='--smoke-test' in sys.argv
    app=QApplication([a for a in sys.argv if a!='--smoke-test']); app.setApplicationName('DNS Network Analyzer')
    if smoke:
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as folder:
            QSettings.setDefaultFormat(QSettings.Format.IniFormat)
            QSettings.setPath(QSettings.Format.IniFormat,QSettings.Scope.UserScope,folder)
            # Avoid reading or changing normal provider settings.
            globals()['data_path']=lambda:Path(folder)/'data'
            w=Window(); w.show(); w.theme(False); w.theme(True); QTimer.singleShot(150,app.quit); sys.exit(app.exec())
    w=Window(); w.show(); sys.exit(app.exec())
