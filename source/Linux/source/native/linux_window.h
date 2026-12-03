#pragma once
#include <cstdint>
#include <functional>
using HWND = unsigned long;
HWND linux_create();
void linux_layout(HWND win,int x,int y,int width,int height,bool visible);
void linux_destroy(HWND win);
bool linux_focused(HWND win);
void linux_size(HWND win,int& w,int& h);
void linux_full(HWND win,bool full);
void linux_poll(HWND win,const std::function<void()>& resize,const std::function<void()>& close);
constexpr int VK_ESCAPE=27,VK_TAB=9,VK_LEFT=37,VK_RIGHT=39,VK_F5=116,VK_F11=122,VK_F12=123,
 VK_OEM_PLUS=187,VK_OEM_MINUS=189,VK_ADD=107,VK_SUBTRACT=109,VK_NUMPAD0=96;

