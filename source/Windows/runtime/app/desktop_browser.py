"""Coordinate Appa's three sandboxed Chromium panes through inherited pipes."""
from collections import deque
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
from ctypes import wintypes as W
import json
import os
from pathlib import Path
import queue
import re
import stat
import subprocess
import sys
import secrets
import threading
import time
from urllib.parse import urlsplit

APP = Path(__file__).resolve().parent
sys.path.insert(0,str(APP))
from desktop_files import LIMIT, InactiveWindow, checked_save, choose_download, copy_address, discard_stage, stage_name
from desktop_policy import MESSAGES, WebGuard, canonical_address, parse_address
from research_migration import migrate_research


def read_bootstrap():
    raw = sys.stdin.buffer.readline(16385)
    if len(raw)>16384 or not raw.endswith(b"\n"):
        raise ValueError("Missing launcher parameters")
    settings=json.loads(raw)
    expected={"protocol","profile","state_dir","site_profile","smoke","url","origin","proxy_url",
              "session_token","csrf_token","proxy_password","proxy_username"}
    if set(settings)!=expected or settings["protocol"]!=3 or type(settings["smoke"]) is not bool:
        raise ValueError("Invalid launcher parameters")
    run=Path(settings["profile"])
    site=settings["site_profile"]
    if (not run.is_absolute() or not run.is_dir() or not run.name.startswith("run-")
        or site not in ("",str(run.parent/"sites/personal")) or (settings["smoke"] and site)
        or Path(settings["state_dir"]) != (run.parent if site else run)/"state"
        or settings["proxy_username"]!="appa"):
        raise ValueError("Invalid launcher profile")
    for field in ("origin","proxy_url"):
        value=settings[field]
        if not re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}",value) or not urlsplit(value).port:
            raise ValueError("Invalid loopback service")
    if settings["origin"]==settings["proxy_url"] or any(not re.fullmatch("[A-Za-z0-9_-]{43}",settings[k]) for k in ("csrf_token","session_token","proxy_password")):
        raise ValueError("Invalid local service credentials")
    return settings


def private_dir(path):
    path.mkdir(exist_ok=True)
    info=path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT or path.resolve()!=path:
        raise ValueError("Unexpected profile directory")
    return path


def byte_count(value):
    # CEF serializes some integral byte counts as JSON doubles.
    if type(value) is int or (type(value) is float and value.is_integer()):
        return int(value)
    return None


@dataclass
class Tab:
    id: int
    parent: int | None = None
    url: str = ""
    title: str = ""
    last_opened: str = ""
    blocked: dict | None = None
    blocked_url: str = ""
    status: str = ""
    back: bool = False
    forward: bool = False
    intent: int = 0
    recovering: bool = False
    owned_nav: int = 0
    last_request: int = -1
    file_url: str = ""
    transfer: tuple | None = None
    finding: bool = False
    find_query: str = ""
    find_status: str = ""
    find_count: int = -1
    find_active: int = 0
    zoom: int = 100

    def summary(self):
        host = self.blocked["host"] if self.blocked else urlsplit(self.url).netloc
        title = "".join(c for c in self.title if c.isprintable())[:120]
        return dict(tab=self.id, title=title, url="https://" + host + "/" if host else "",
                    blocked=bool(self.blocked))


class Browser:
    def __init__(self,s,network_test):
        self.s=s
        self.profile=Path(s["profile"])
        self.smoke=s["smoke"]
        self.network_test=network_test
        self.network_stage=0
        self.events=queue.Queue(512)
        self.foreground=ThreadPoolExecutor(2,thread_name_prefix="Navigation")
        self.resources=ThreadPoolExecutor(3,thread_name_prefix="Web resource")
        self.files=ThreadPoolExecutor(1,thread_name_prefix="Download")
        self.guard=WebGuard(s)
        self.pending=0
        self.closing=False
        self.init_tabs()
        self.ready=set()
        self.owner=0
        self.reported=False
        self.test_complete=False
        self.last_state=None
        self.deadline=time.monotonic()+55
        self.cef_started=False
        root=private_dir((Path(s["site_profile"]) if s["site_profile"] else self.profile)/"cef-sites")
        if s["site_profile"]:
            self.active.status=migrate_research(Path(s["state_dir"]),root)
        home=APP.parent/"cef"
        self.child=subprocess.Popen([str(home/"appa-guest.exe")],cwd=home,
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW)
        self.send("init",parentPid=os.getpid(),profile=str(root),stageDir=str(self.profile),
                  proxyPort=urlsplit(s["proxy_url"]).port,proxyPassword=s["proxy_password"],
                  apiPort=urlsplit(s["origin"]).port,sessionToken=s["session_token"],csrfToken=s["csrf_token"],
                  smoke=self.smoke)
        threading.Thread(target=self.read_child,daemon=True).start()

    def send(self,kind,**data):
        packet=(json.dumps(dict(type=kind,**data),ensure_ascii=False,separators=(",",":"))+"\n").encode()
        if len(packet)>65536:
            raise ValueError("Control message too large")
        self.child.stdin.write(packet)
        self.child.stdin.flush()

    def read_child(self):
        try:
            while line:=self.child.stdout.readline(65537):
                if len(line)>65536 or not line.endswith(b"\n"):
                    raise ValueError("Invalid native message size")
                value=json.loads(line)
                if not isinstance(value,dict):
                    raise ValueError("Invalid native message")
                self.events.put(value,timeout=8)
        finally:
            self.events.put({"type":"exit"})

    def init_tabs(self):
        self.protection_link = None
        self.worker = Tab(0)  # Shared workers have no visible page or navigation.
        self.tabs = {1: Tab(1)}
        self.next_tab = 2
        self.active = self.tabs[1]
        self.closed_urls = deque(maxlen=12)
        self.bookmark_revision = 0
        self.view = "research"
        self.expanded = False
        self.bookmarks = False
        self.tools = False
        self.last_layout = None
        self.visible = False

    def select(self, tab, focus=False):
        self.active = tab
        self.view = "web"
        self.bookmarks = self.tools = False
        self.update()
        if focus:
            self.send("addressFocus")

    def new_tab(self, url="", parent=None):
        if len(self.tabs) >= 24:
            self.active.status = "Close a tab before opening another."
            self.update()
            return
        tab = Tab(self.next_tab, parent)
        self.next_tab += 1
        self.tabs[tab.id] = tab
        self.send("createTab", tab=tab.id)
        self.select(tab, focus=not url)
        if url:
            self.navigate(url)

    def close_tab(self, tab):
        if tab.transfer:
            tab.status = "Wait for the download to finish before closing this tab."
            self.select(tab)
            return
        if not tab.blocked and parse_address(tab.url):
            self.closed_urls.append(tab.url)
        order = list(self.tabs)
        position = order.index(tab.id)
        del self.tabs[tab.id]
        if not self.tabs:
            # Keep a blank native page ready for the next visit to Live Web.
            blank = Tab(self.next_tab)
            self.next_tab += 1
            self.tabs[blank.id] = blank
            self.active = blank
            self.send("createTab", tab=blank.id)
            self.action("research")
        elif tab is self.active:
            adjacent = order[position + 1] if position + 1 < len(order) else order[position - 1]
            self.select(self.tabs.get(tab.parent, self.tabs[adjacent]))
        else:
            self.update()
        self.send("closeTab", tab=tab.id)

    def compact(self):
        tab = self.active
        return self.expanded and not tab.file_url and tab.status in ("", "Loading…")

    def protection_action(self):
        tab = self.active
        enabled = self.guard.local_protection
        can_enable = not enabled and tab.blocked and tab.blocked.get("verdict") == "resolver-offline"
        if self.view != "web" or not (can_enable or (enabled and self.tools)):
            self.protection_link = None
            return None
        # This address is issued only to the trusted toolbar and for one tab
        # intent. It is never placed in a page URL, history or network request.
        scope = (tab.id, tab.intent, not enabled)
        if self.protection_link is None or self.protection_link[0] != scope:
            self.protection_link = (scope, "appa-settings:live-web/" + secrets.token_urlsafe(24))
        return {"url": self.protection_link[1], "enable": not enabled}

    def activate_protection_link(self, url, tab_id):
        tab = self.active
        action = self.protection_action()
        if not action or type(tab_id) is not int or tab_id != tab.id or url != action["url"]:
            return
        self.protection_link = None
        enabled = action["enable"]
        if not self.guard.set_local_protection(enabled):
            tab.status = "Appa could not confirm the protection setting. Online checks are required."
            self.update()
            return
        self.tools = False
        if enabled:
            self.navigate(tab.blocked_url)
        else:
            self.update()

    def state(self):
        tab = self.active
        return dict(tab=tab.id, tabs=[item.summary() for item in self.tabs.values()],
                    canReopen=bool(self.closed_urls), bookmarkRevision=self.bookmark_revision,
                    localProtection=self.guard.local_protection, protectionAction=self.protection_action(),
                    tools=self.tools, finding=tab.finding,
                    findStatus=tab.find_status, findQuery=tab.find_query, zoom=tab.zoom,
                    url="" if tab.blocked else tab.url, status=tab.status, blocked=tab.blocked,
                    expanded=self.expanded, compact=self.compact(), bookmarks=self.bookmarks,
                    mode=self.view, discardDraft=False, context="Personal" if self.s["site_profile"] else "Temporary",
                    back=bool(tab.last_opened and tab.last_opened != tab.blocked_url) if tab.blocked else tab.back,
                    forward=bool(tab.forward and not tab.blocked), retry=bool(tab.blocked_url), file=bool(tab.file_url))

    def update(self, discard=False):
        if not self.cef_started:
            return
        self.panes()
        state = self.state()
        state["discardDraft"] = discard
        if state != self.last_state or discard:
            self.send("toolbarState", state=state)
            self.last_state = state

    def panes(self):
        tab = self.active
        self.visible = self.view == "web" and not tab.blocked
        height = 46 if self.compact() else 70
        if self.view == "web":
            height += 36 if len(self.tabs) > 1 else 0
            height += 280 if self.bookmarks else 96 if self.tools else 40 if tab.finding else 0
        layout = dict(tab=tab.id, web=self.visible, research=self.view=="research", barHeight=height,
                      escape=self.bookmarks or self.tools or tab.finding)
        if layout != self.last_layout:
            self.send("panes", **layout)
            self.last_layout = layout

    def evaluate(self, tab, url, resource, tag, id_=0):
        event = dict(type="verdict", tab=tab.id, url=url, resource=resource, tag=tag, id=id_, intent=tab.intent)
        if self.pending >= (108 if resource == "mainFrame" else 96):
            self.verdict(tab, dict(event, verdict="unavailable"))
            return
        self.pending += 1
        pool = self.foreground if resource == "mainFrame" else self.resources
        future = pool.submit(self.guard.check, url, resource)
        def done(job):
            try:
                event["verdict"] = job.result()
            except Exception:
                event["verdict"] = "unavailable"
            self.events.put(event)
        future.add_done_callback(done)

    def show_block(self, tab, url, verdict):
        dest = parse_address(url)
        if not dest or verdict not in MESSAGES:
            return
        tab.intent += 1
        tab.blocked = {"host":dest[0].netloc, "verdict":verdict, "reason":MESSAGES[verdict]}
        tab.blocked_url = url
        if tab is self.active:
            self.bookmarks = self.tools = False
        tab.finding = tab.recovering = False
        tab.owned_nav = 0
        tab.url = tab.title = tab.status = tab.file_url = ""
        self.panes()
        self.send("action", tab=tab.id, name="discard")
        self.update()

    def navigate(self, url):
        tab = self.active
        self.bookmarks = self.tools = False
        parsed = parse_address(url)
        if not parsed:
            tab.status = "Enter a public HTTPS address."
            self.update()
            return
        url = canonical_address(url, parsed)
        self.view = "web"
        tab.intent += 1
        tab.owned_nav = 0
        tab.last_request = -1
        tab.recovering = False
        tab.status = "Loading…"
        self.update()
        self.evaluate(tab, url, "mainFrame", "go")

    def verdict(self, tab, event):
        tag = event["tag"]
        current = event["intent"] == tab.intent
        allowed = event["verdict"] == "unlisted" or (event["verdict"] == "local-only" and self.guard.local_protection)
        url = event["url"]
        if tag == "request":
            allowed = allowed and current and (not tab.blocked or tab.recovering)
            self.send("decision", tab=tab.id, id=event["id"], allow=bool(allowed))
            if current and not allowed and tab.last_request == event["id"] and event["resource"] == "mainFrame":
                self.show_block(tab, url, event["verdict"])
        elif tag == "commit" and (url != tab.url or tab.blocked):
            return
        elif current and not allowed:
            self.show_block(tab, url, event["verdict"])
        elif current and tag == "go":
            tab.owned_nav = tab.intent
            tab.recovering = bool(tab.blocked)
            self.send("navigate", tab=tab.id, id=tab.owned_nav, url=url)
        elif current and tag == "commit":
            tab.last_opened = url
            self.update()

    def stop_find(self, tab):
        if tab.finding:
            self.send("stopFind", tab=tab.id)
            tab.finding = False
            tab.find_status = ""

    def action(self, a, url="", target=None, text=""):
        tab = self.active
        if a in ("select-tab", "close-tab"):
            chosen = self.tabs.get(target if target is not None else tab.id)
            if chosen:
                if a == "select-tab":
                    self.select(chosen)
                else:
                    self.close_tab(chosen)
            return
        if target is not None and target != tab.id:
            return
        if a == "new-tab":
            self.new_tab()
        elif a == "open-tab" and parse_address(url):
            self.new_tab(url, tab.id)
        elif a == "reopen-tab" and self.closed_urls:
            if len(self.tabs) >= 24:
                self.new_tab()
            else:
                self.new_tab(self.closed_urls.pop())
        elif a in ("next-tab", "previous-tab"):
            order = list(self.tabs)
            step = 1 if a == "next-tab" else -1
            self.select(self.tabs[order[(order.index(tab.id) + step) % len(order)]])
        elif a in ("research", "show-saved", "explore-search"):
            if a=="explore-search" and (not isinstance(url,str) or not url.strip() or len(url)>500):
                return
            self.view = "research"
            self.expanded = self.bookmarks = self.tools = False
            self.update()
            if a == "show-saved":
                self.send("showSaved", query=url[:300])
            elif a == "explore-search":
                self.send("exploreSearch", query=url.strip())
        elif a in ("web", "address-focus"):
            self.select(tab, focus=True)
        elif a == "go":
            if isinstance(url, str) and url.startswith("appa-settings:"):
                self.activate_protection_link(url, target)
            else:
                self.navigate(url)
        elif self.view != "web":
            return
        elif a in ("bookmarks", "dismiss-bookmarks", "tools", "dismiss-tools"):
            self.bookmarks = a == "bookmarks"
            self.tools = a == "tools"
            if self.bookmarks or self.tools:
                self.stop_find(tab)
            self.update()
        elif a == "escape" and (self.bookmarks or self.tools or tab.finding):
            self.bookmarks = self.tools = False
            self.stop_find(tab)
            self.update()
        elif a in ("expand", "escape"):
            self.tools = False
            self.send("expand", expanded=a == "expand" and not self.expanded)
            self.update()
        elif a == "find" and not tab.blocked:
            self.bookmarks = self.tools = False
            tab.finding = True
            self.update()
            self.send("focusFind")
        elif a == "stop-find":
            self.stop_find(tab)
            self.update()
        elif a in ("find-next", "find-previous") and tab.finding:
            query = url[:512]
            repeat = query == tab.find_query and bool(tab.find_status)
            if not repeat:
                tab.find_count, tab.find_active = -1, 0
            tab.find_query = query
            tab.find_status = ""
            if query:
                self.send("find", tab=tab.id, text=query, forward=a=="find-next", next=repeat)
            else:
                self.send("stopFind", tab=tab.id)
            self.update()
        elif a in ("zoom-in", "zoom-out", "zoom-reset"):
            self.send("zoom", tab=tab.id, delta={"zoom-in":1, "zoom-out":-1, "zoom-reset":0}[a])
        elif a == "save-passage" and self.visible:
            if url != tab.url or not parse_address(url):
                tab.status = "The page changed. Select the passage again."
            elif not text.strip() or len(text)>8000 or len(url)>3000:
                tab.status = "Choose up to 8,000 characters on a page with a shorter address."
            else:
                self.send("savePassage", tab=tab.id, url=url, text=text)
            self.update()
        elif a in ("reload", "back", "forward"):
            self.bookmarks = self.tools = False
            self.update()
            if tab.blocked:
                if a == "reload":
                    self.navigate(tab.blocked_url)
                elif a == "back" and tab.last_opened:
                    self.navigate(tab.last_opened)
            elif (a == "reload" and parse_address(tab.url)) or (a == "back" and tab.back) or (a == "forward" and tab.forward):
                tab.intent += 1
                tab.owned_nav = 0
                self.send("action", tab=tab.id, name=a)
        elif a == "copy-file" and tab.file_url and copy_address(self.owner, tab.file_url):
            tab.status = "Address copied. Check for private details before sharing."
            self.update()

    def download(self,tab,m):
        id_,url=m["id"],m.get("url")
        parsed=parse_address(url)
        total=byte_count(m.get("total"))
        if (not parsed or not parse_address(m.get("originalUrl")) or tab.transfer is not None or tab is not self.active or not self.visible
                or m.get("gesture") is not True or total is None or not -1<=total<=LIMIT):
            self.send("save",tab=tab.id,id=id_,path="")
            if tab is self.active and self.visible and m.get("gesture") is True:
                if tab.transfer is not None:
                    tab.status="A download is already running in this tab."
                elif total is not None and total>LIMIT:
                    tab.status="This file exceeds the 128 MiB download limit."
                else:
                    tab.status="Appa could not verify this download request."
                self.update()
            return
        tab.file_url=""
        try:
            target=choose_download(self.owner,self.profile,parsed[0].hostname,m.get("name"))
        except InactiveWindow:
            target=None
            tab.file_url=url
            tab.status="Return to Appa and choose the link again."
        except ValueError:
            target=None
            tab.file_url=url
            tab.status="Choose a new filename on the profile drive."
        except OSError:
            target=None
            tab.file_url=url
            tab.status="Windows could not open the save dialog. Try again."
        if not target:
            self.send("save",tab=tab.id,id=id_,path="")
            if not tab.file_url:
                tab.status="Download canceled."
        else:
            stage=stage_name(self.profile,target)
            tab.transfer=(id_,url,target,stage)
            tab.file_url=""
            tab.status="Downloading "+target.name+"…"
            self.send("save",tab=tab.id,id=id_,path=str(stage))
        self.update()

    def download_done(self,tab,m):
        if not tab.transfer or tab.transfer[0]!=m["id"]:
            return
        _,url,target,stage=tab.transfer
        received=byte_count(m.get("received"))
        if m.get("ok") is not True or url!=m.get("url") or received is None or not 0<=received<=LIMIT:
            discard_stage(stage)
            tab.transfer=None
            tab.status="Download interrupted or canceled."
        else:
            parts=urlsplit(url)
            tab.status="Checking "+target.name+"…"
            task=self.files.submit(checked_save,stage,target,"https://"+parts.netloc)
            def complete(job):
                try:
                    message=job.result()
                except Exception:
                    message="Appa could not confirm the save. Check the destination before retrying."
                self.events.put({"type":"saved","tab":tab.id,"text":message})
            task.add_done_callback(complete)
        self.update()

    def handle(self,m):
        kind=m["type"]
        if kind=="exit":
            return False
        if kind=="ready":
            expected=(APP.parent/"ui/engine-version.txt").read_text(encoding="ascii").strip()
            if m.get("version")!=expected:
                raise ValueError("Wrong Chromium build")
            self.ready.add("web")
        elif kind=="trustedReady":
            self.ready.add("local")
        elif kind=="window":
            self.owner=int(m["window"])
            process=W.DWORD()
            user=C.WinDLL("user32",winmode=0x800)
            user.GetWindowThreadProcessId.argtypes=[W.HWND,C.POINTER(W.DWORD)]
            user.GetWindowThreadProcessId(self.owner,C.byref(process))
            if process.value!=self.child.pid:
                raise ValueError("Wrong native owner")
            self.ready.add("owner")
        elif kind=="closing":
            self.closing=True
            self.deadline=time.monotonic()+8
        elif kind=="uiAction":
            self.action(m.get("action"),m.get("url",""),m.get("tab"),m.get("text",""))
        elif kind=="expanded":
            self.expanded=self.view=="web" and m.get("expanded") is True
            self.update()
        elif kind=="workspaceLink":
            url=m.get("url")
            if self.active.url or self.active.blocked:
                self.new_tab(url)
            else:
                self.navigate(url)
        else:
            if kind=="verdict":
                self.pending-=1
            tab=self.tabs.get(m.get("tab"))
            if m.get("tab")==0:
                if kind=="request" and m.get("resourceType")!="other":
                    self.send("decision",tab=0,id=m["id"],allow=False)
                elif kind in ("request","verdict"):
                    self.page_event(self.worker,kind,m)
                return True
            if tab is not None:
                self.page_event(tab,kind,m)
        return True

    def page_event(self,tab,kind,m):
        if kind=="request":
            main=m.get("resourceType")=="mainFrame"
            url=m.get("url")
            if main and url=="about:blank":
                self.send("decision",tab=tab.id,id=m["id"],allow=True)
            elif tab.blocked and not tab.recovering:
                self.send("decision",tab=tab.id,id=m["id"],allow=False)
            else:
                if main:
                    tab.last_request=m["id"]
                self.evaluate(tab,url,m.get("resourceType","other"),"request",m["id"])
        elif kind=="verdict":
            self.verdict(tab,m)
        elif kind=="state":
            tab.back=m.get("back") is True
            tab.forward=m.get("forward") is True
            raw=m.get("url")
            if not tab.blocked:
                tab.title=m.get("title","")[:120]
                if raw=="about:blank":
                    tab.url=tab.title=""
                elif raw!=tab.url and parse_address(raw):
                    # A same-document route can change without a network callback.
                    if self.guard.snapshot and self.guard.snapshot.matches(raw):
                        self.show_block(tab,raw,"url-listed")
                        return
                    tab.url=raw
                    if not self.guard.fresh():
                        self.evaluate(tab,raw,"mainFrame","commit")
                if m.get("loading"):
                    tab.status="Loading…"
                elif tab.status=="Loading…":
                    tab.status=""
            self.update()
        elif kind=="loaded":
            if not tab.blocked and m.get("url")==tab.url and parse_address(tab.url):
                self.evaluate(tab,tab.url,"mainFrame","commit")
        elif kind=="finished" and tab.owned_nav and m["id"]==tab.owned_nav:
            url=m.get("url")
            tab.owned_nav=0
            tab.recovering=False
            if m.get("ok") and parse_address(url):
                if self.guard.snapshot and self.guard.snapshot.matches(url):
                    self.show_block(tab,url,"url-listed")
                    return
                tab.blocked=None
                tab.blocked_url=""
                tab.url=tab.last_opened=url
                tab.status=""
                self.send("action",tab=tab.id,name="unmute")
            elif not tab.blocked:
                tab.status="The website could not be opened."
            self.update()
        elif kind=="failure" and m.get("code")!=-3 and not tab.blocked:
            tab.status="The website could not be opened."
            self.update()
        elif kind=="focus" and tab is self.active and self.visible:
            self.bookmarks=self.tools=False
            self.update()
        elif kind=="findResult" and tab.finding and tab.find_query:
            count=m.get("count",-1)
            active=m.get("active",-1)
            if count>=0:
                tab.find_count=count
            if active>=0:
                tab.find_active=active
            # Chromium can deliver the total and active ordinal separately.
            if tab.find_count>0:
                if 0<tab.find_active<=tab.find_count:
                    tab.find_status=f"{tab.find_active} of {tab.find_count}"
                else:
                    tab.find_status="1 match" if tab.find_count==1 else f"{tab.find_count} matches"
            elif tab.find_count==0 and m.get("final"):
                tab.find_status="No matches"
            self.update()
        elif kind=="zoomResult":
            tab.zoom=m["zoom"]
            self.update()
        elif kind=="passageResult":
            if m.get("ok"):
                self.bookmark_revision+=1
            tab.status="Passage saved in Research." if m.get("ok") else m.get("error") or "Passage could not be saved."
            self.update()
        elif kind=="download":
            self.download(tab,m)
        elif kind=="downloadDone":
            self.download_done(tab,m)
        elif kind=="progress" and tab.transfer and m.get("id")==tab.transfer[0]:
            received=byte_count(m.get("received"))
            if received is None or not 0<=received<=LIMIT:
                self.send("cancel",tab=tab.id,id=m["id"])
        elif kind=="saved":
            tab.transfer=None
            tab.status=m["text"]
            self.update()

    def check_ready(self):
        if self.ready!={"web","local","owner"} or self.cef_started:
            return
        self.cef_started=True
        self.panes()
        self.update()
        if self.network_test:
            self.navigate("https://example.com/")
        elif self.smoke:
            self.test_complete=True
            self.closing=True
            self.send("action",name="close")
        else:
            self.send("show")
            print("APPA_READY",flush=True)
            self.reported=True

    def network_step(self):
        if not self.network_test or self.closing or not self.cef_started:
            return
        sites=("https://example.com/","https://phishing.testcategory.com/","https://malware.testcategory.com/",
               "https://securepubads.g.doubleclick.net/robots.txt","https://example.com/")
        expected=("unlisted","listed","listed","ad","unlisted")
        step=self.network_stage
        correct=(self.active.blocked and self.active.blocked_url==sites[step] and self.active.blocked["verdict"]==expected[step]
                 if expected[step]!="unlisted" else not self.active.blocked and self.active.last_opened==sites[step] and self.active.url==sites[step])
        if not correct:
            return
        self.network_stage+=1
        if self.network_stage==len(sites):
            self.test_complete=True
            self.closing=True
            self.send("action",name="close")
        else:
            self.navigate(sites[self.network_stage])

    def run(self):
        try:
            while True:
                if time.monotonic()>self.deadline and (not self.cef_started or self.smoke or self.closing):
                    raise TimeoutError("The Chromium panes did not complete startup")
                try:
                    message=self.events.get(timeout=.4)
                except queue.Empty:
                    continue
                if not self.handle(message):
                    break
                self.check_ready()
                self.network_step()
            if self.child.wait(timeout=4)!=0:
                raise RuntimeError("Native Chromium exited unexpectedly")
            if self.smoke:
                if not self.test_complete:
                    raise RuntimeError("Startup test failed")
                print("APPA_NETWORK_OK" if self.network_test else "APPA_SMOKE_OK",flush=True)
        finally:
            for pool in (self.foreground,self.resources,self.files):
                pool.shutdown(wait=False,cancel_futures=True)
            if self.child.poll() is None:
                self.child.kill()


if __name__=="__main__":
    try:
        Browser(read_bootstrap(),"--network-test" in sys.argv[1:]).run()
    except Exception as exc:
        print("APPA_STAGE_FAILURE_NATIVE_"+type(exc).__name__.upper(),flush=True)
        sys.exit(1)
