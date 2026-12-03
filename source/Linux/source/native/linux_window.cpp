#include "linux_window.h"
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <algorithm>
#include <unistd.h>
static Display* display=nullptr;
static Atom close_atom,protocol_atom;
HWND linux_create(){
 XInitThreads();
 display=XOpenDisplay(nullptr);if(!display)return 0;
 int s=DefaultScreen(display);
 auto root=RootWindow(display,s);
 auto win=XCreateSimpleWindow(display,root,20,20,1130,790,0,0,0x17191c);
 XStoreName(display,win,"Appa Alpha 1");
 XClassHint cls{const_cast<char*>("appa"),const_cast<char*>("Appa")};XSetClassHint(display,win,&cls);
 close_atom=XInternAtom(display,"WM_DELETE_WINDOW",False);protocol_atom=XInternAtom(display,"WM_PROTOCOLS",False);
 XSetWMProtocols(display,win,&close_atom,1);
 XSelectInput(display,win,StructureNotifyMask);
 XMapWindow(display,win);XFlush(display);return win;
}
void linux_size(HWND win,int& w,int& h){XWindowAttributes a{};if(XGetWindowAttributes(display,win,&a)){w=a.width;h=a.height;}}
bool linux_focused(HWND win){
 Window node=0;int revert=0;XGetInputFocus(display,&node,&revert);
 for(int i=0;node>1&&i<32;i++){
  if(node==win)return true;
  Window root=0,parent=0,*children=nullptr;unsigned n=0;
  if(!XQueryTree(display,node,&root,&parent,&children,&n))break;
  if(children)XFree(children);
  if(node==root||parent==node)break;node=parent;
 }
 return false;
}
void linux_layout(HWND win,int x,int y,int w,int h,bool visible){
 if(!win)return;
 if(visible){XMoveResizeWindow(display,win,x,y,std::max(1,w),std::max(1,h));XMapRaised(display,win);}
 else XUnmapWindow(display,win);
 XFlush(display);
}
void linux_destroy(HWND win){if(win){XDestroyWindow(display,win);XFlush(display);}}
void linux_full(HWND win,bool full){XEvent ev{};ev.xclient.type=ClientMessage;ev.xclient.window=win;
 ev.xclient.message_type=XInternAtom(display,"_NET_WM_STATE",False);ev.xclient.format=32;
 ev.xclient.data.l[0]=full?1:0;ev.xclient.data.l[1]=XInternAtom(display,"_NET_WM_STATE_FULLSCREEN",False);
 ev.xclient.data.l[3]=1;
 XSendEvent(display,DefaultRootWindow(display),False,SubstructureRedirectMask|SubstructureNotifyMask,&ev);XFlush(display);
}
void linux_poll(HWND win,const std::function<void()>& resize,const std::function<void()>& close){
 while(XPending(display)){XEvent e{};XNextEvent(display,&e);
 if(e.xany.window!=win)continue;
 if(e.type==ConfigureNotify&&resize)resize();
 if(e.type==ClientMessage&&e.xclient.message_type==protocol_atom&&static_cast<Atom>(e.xclient.data.l[0])==close_atom&&close)close();
 }
}

