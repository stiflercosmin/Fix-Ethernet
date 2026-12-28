import os
import threading
import time
from pathlib import Path
import gi
gi.require_version('Gtk','4.0')
from gi.repository import Gtk, Gio, GLib, Pango
import privacy

def text(value='',style='muted'):
    return Gtk.Label(label=value,xalign=0,wrap=True,wrap_mode=Pango.WrapMode.WORD_CHAR,
                     max_width_chars=57,selectable=True,css_classes=[style])

class PrivacyPanel:
    def __init__(self,window,nic,run):
        self.window=window
        self.run=run
        self.serial=0
        self.view=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=10)
        self.head=text('Reading settings…','number')
        self.view.append(self.head)
        self.view.append(text('Checks every minute while open. Changes can be routine. Passive monitoring cannot be detected here.'))
        buttons=Gtk.Box(spacing=8)
        self.view.append(buttons)
        self.check=Gtk.Button(label='Check now')
        self.store=Gtk.Button(label='Save baseline',css_classes=['primary'])
        self.clear=Gtk.Button(label='Forget')
        for b in (self.check,self.store,self.clear): buttons.append(b)
        self.check.connect('clicked',lambda *_: self.scan())
        self.store.connect('clicked',self.confirm)
        self.clear.connect('clicked',self.confirm)
        self.caption=text()
        self.view.append(self.caption)
        self.scroll=Gtk.ScrolledWindow(vexpand=True,min_content_height=180,hscrollbar_policy=Gtk.PolicyType.NEVER)
        self.view.append(self.scroll)
        self.cards=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=9)
        self.scroll.set_child(self.cards)
        self.lines={}
        self.extra={}
        self.expanders={}
        self.diffs={}
        for key,title in privacy.TITLES.items():
            card=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=5,css_classes=['card'])
            card.append(text(title,'number'))
            self.lines[key]=text()
            card.append(self.lines[key])
            self.diffs[key]=text('','warn')
            card.append(self.diffs[key])
            if key in ('apps','roots'):
                more=Gtk.Expander(label='View peers' if key=='apps' else 'View authority names')
                self.extra[key]=text()
                self.expanders[key]=more
                more.set_child(self.extra[key])
                card.append(more)
            self.cards.append(card)
        self.cards.append(text('A new trusted authority, proxy or gateway can redirect or inspect traffic. Check unexpected changes against updates, VPNs and router settings. New processes are common when opening apps.'))
        self.cards.append(text('DNS and gateways apply to the selected adapter. Proxy and trust settings are system or desktop readings. TCP connections cover all interfaces. Browsers and VPNs may use other settings.'))
        self.switch(nic)
        GLib.timeout_add_seconds(60,self.scan)

    def switch(self,nic):
        self.nic=nic
        self.path=Path(GLib.get_user_data_dir())/'fix-ethernet'/('baseline-'+nic+'.json')
        self.unreadable=False
        try: self.base=privacy.load(self.path)
        except (ValueError,OSError):
            self.base={}
            self.unreadable=True
        self.seen={}
        self.data={}
        self.when=''
        self.busy=False
        self.clear.set_sensitive(bool(self.base) or self.unreadable)
        self.store.set_label('Replace baseline' if self.base else 'Save baseline')
        self.caption.set_label('Checking '+nic+'…')
        for w in (*self.lines.values(),*self.diffs.values(),*self.extra.values()): w.set_label('')
        self.scan()

    def scan(self):
        if self.busy: return True
        self.serial+=1
        serial=self.serial
        nic=self.nic
        self.busy=True
        self.store.set_sensitive(False)
        self.check.set_sensitive(False)
        self.head.set_label('Checking local settings…')
        def worker():
            try: result=privacy.collect(self.run,nic,os.environ.get('XDG_CURRENT_DESKTOP',''))
            except Exception: result={k:None for k in privacy.TITLES}
            GLib.idle_add(self.show_result,serial,result)
        threading.Thread(target=worker,daemon=True).start()
        return True

    def show_result(self,serial,result):
        if self.serial!=serial: return
        self.busy=False
        self.check.set_sensitive(True)
        self.data=result
        self.when=time.strftime('%H:%M:%S')
        self.store.set_sensitive(any(result.get(k) is not None for k in privacy.TITLES))
        self.render()

    def render(self):
        base=self.base.get('values',{})
        changes=privacy.changes(self.data,base)
        missing=0
        compared=0
        alerts=[]
        for k,title in privacy.TITLES.items():
            v=self.data.get(k)
            value=privacy.describe(k,v)
            if v is None:
                missing+=1
                if k=='mac': value='Unavailable · requires a cached neighbor entry'
            elif k=='apps':
                peers=self.data.get('peers',[])
                value=f'{len(peers)} connections · {len(v)} named processes'
                self.extra[k].set_label('\n'.join(f'{name}   {peer}' for name,peer in peers) or 'No established TCP connections')
            elif k=='roots': self.extra[k].set_label('\n'.join(sorted(v.values())))
            elif k=='dot': value+='  ·  Resolver setting only'
            if k in self.extra:
                self.expanders[k].set_visible(v is not None)
            self.lines[k].set_label(value)
            diff=changes.get(k,'')
            if v is not None and base.get(k) is not None:
                compared+=1
                if diff:
                    marker=diff if k=='apps' else v
                    if marker!=self.seen.get(k): alerts.append(title)
                    self.seen[k]=marker
                else: self.seen.pop(k,None)
            elif v is not None and self.base: diff='Not recorded in baseline'
            self.diffs[k].set_label(diff)
            self.diffs[k].set_visible(bool(diff))
        if self.unreadable: summary='Saved baseline could not be read'
        elif not self.base: summary='Review readings before saving a baseline'
        else: summary=f'{len(changes)} changed · {compared} compared'
        self.head.set_label(summary+f' · {missing} unavailable')
        self.head.set_css_classes(['warn' if changes or self.unreadable else 'number'])
        self.caption.set_label('Checked '+self.when+'  ·  '+('Baseline '+self.base['saved'] if self.base else 'No baseline for '+self.nic))
        if alerts:
            n=Gio.Notification.new('Fix Ethernet · Changes to review')
            n.set_body(', '.join(alerts))
            self.window.get_application().send_notification('privacy',n)

    def confirm(self,button):
        remove=button is self.clear
        if self.busy and not remove: return
        nic=self.nic
        snapshot=self.data
        msg=('Delete this adapter’s saved comparison?' if remove else
             'Save the displayed readings for '+nic+'? This replaces any previous baseline, including checks now unavailable. Settings, trust entries and process names stay local. TCP peer addresses are excluded.')
        d=Gtk.MessageDialog(transient_for=self.window,modal=True,text=button.get_label()+'?',secondary_text=msg)
        d.add_button('Cancel',Gtk.ResponseType.CANCEL)
        d.add_button(button.get_label(),Gtk.ResponseType.OK)
        def done(dialog,response):
            dialog.destroy()
            if response!=Gtk.ResponseType.OK or nic!=self.nic: return
            try:
                if remove:
                    self.path.unlink(missing_ok=True)
                    self.base={}
                else: self.base=privacy.save(self.path,snapshot)
            except (OSError,ValueError):
                self.head.set_label('Could not update the baseline.')
                return
            self.unreadable=False
            self.clear.set_sensitive(bool(self.base))
            self.store.set_label('Replace baseline' if self.base else 'Save baseline')
            self.seen={}
            self.render()
        d.connect('response',done)
        d.present()
