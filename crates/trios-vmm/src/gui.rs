//! Zero-dependency live host GUI window (`--gui`) dynamically loaded from `libSDL3.so.0` via `dlopen`.
//! Displays the TriOS 800x500 32-bit ARGB linear framebuffer and forwards live mouse motion,
//! clicks/drags, and keyboard typing directly into the bare-metal microkernel!

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::ptr;
use trios_formats::boot::{
    InputEvent, INPUT_EV_KEY, INPUT_EV_MOUSE_DOWN, INPUT_EV_MOUSE_MOVE, INPUT_EV_MOUSE_UP,
};

const RTLD_LAZY: c_int = 1;
const SDL_INIT_VIDEO: u32 = 0x20;
const SDL_PIXELFORMAT_ARGB8888: u32 = 0x1636_2004;
const SDL_TEXTUREACCESS_STREAMING: c_int = 1;
const SDL_WINDOW_RESIZABLE: u64 = 0x20;
const SDL_LOGICAL_PRESENTATION_LETTERBOX: c_int = 2;

const SDL_EVENT_QUIT: u32 = 0x100;
const SDL_EVENT_KEY_DOWN: u32 = 0x300;
const SDL_EVENT_TEXT_INPUT: u32 = 0x303;
const SDL_EVENT_MOUSE_MOTION: u32 = 0x400;
const SDL_EVENT_MOUSE_BUTTON_DOWN: u32 = 0x401;
const SDL_EVENT_MOUSE_BUTTON_UP: u32 = 0x402;

const SDLK_BACKSPACE: u32 = 0x08;
const SDLK_RETURN: u32 = 0x0d;
const SDLK_ESCAPE: u32 = 0x1b;

extern "C" {
    fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
}

type FnInit = unsafe extern "C" fn(u32) -> bool;
type FnCreateWindow = unsafe extern "C" fn(*const c_char, c_int, c_int, u64) -> *mut c_void;
type FnCreateRenderer = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
type FnCreateTexture = unsafe extern "C" fn(*mut c_void, u32, c_int, c_int, c_int) -> *mut c_void;
type FnUpdateTexture = unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void, c_int) -> bool;
type FnRenderClear = unsafe extern "C" fn(*mut c_void) -> bool;
type FnRenderTexture = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void, *const c_void) -> bool;
type FnRenderPresent = unsafe extern "C" fn(*mut c_void) -> bool;
type FnPollEvent = unsafe extern "C" fn(*mut u8) -> bool;
type FnStartTextInput = unsafe extern "C" fn(*mut c_void) -> bool;
type FnHideCursor = unsafe extern "C" fn() -> bool;
type FnSetRenderVSync = unsafe extern "C" fn(*mut c_void, c_int) -> bool;
type FnSetLogicalPres = unsafe extern "C" fn(*mut c_void, c_int, c_int, c_int) -> bool;
type FnConvertEventCoords = unsafe extern "C" fn(*mut c_void, *mut u8) -> bool;
type FnDestroy = unsafe extern "C" fn(*mut c_void);
type FnQuit = unsafe extern "C" fn();

unsafe fn load_sym<T>(lib: *mut c_void, name: &str) -> Result<T, String> {
    let cname = CString::new(name).map_err(|_| name.to_string())?;
    let ptr = dlsym(lib, cname.as_ptr());
    if ptr.is_null() {
        return Err(format!("simbolo SDL3 ausente: {name}"));
    }
    Ok(std::mem::transmute_copy(&ptr))
}

pub struct LiveWindow {
    lib: *mut c_void,
    window: *mut c_void,
    renderer: *mut c_void,
    texture: *mut c_void,
    width: u32,
    update_texture: FnUpdateTexture,
    render_clear: FnRenderClear,
    render_texture: FnRenderTexture,
    render_present: FnRenderPresent,
    poll_event: FnPollEvent,
    convert_event_coords: Option<FnConvertEventCoords>,
    destroy_texture: FnDestroy,
    destroy_renderer: FnDestroy,
    destroy_window: FnDestroy,
    quit: FnQuit,
}

impl LiveWindow {
    pub fn open(width: u32, height: u32, title: &str) -> Result<Self, String> {
        let lib_name = CString::new("libSDL3.so.0").unwrap();
        let lib = unsafe { dlopen(lib_name.as_ptr(), RTLD_LAZY) };
        if lib.is_null() {
            return Err("libSDL3.so.0 nao encontrado no sistema (instale sdl3 para usar --gui)".into());
        }

        unsafe {
            let init: FnInit = load_sym(lib, "SDL_Init")?;
            let create_window: FnCreateWindow = load_sym(lib, "SDL_CreateWindow")?;
            let create_renderer: FnCreateRenderer = load_sym(lib, "SDL_CreateRenderer")?;
            let create_texture: FnCreateTexture = load_sym(lib, "SDL_CreateTexture")?;
            let update_texture: FnUpdateTexture = load_sym(lib, "SDL_UpdateTexture")?;
            let render_clear: FnRenderClear = load_sym(lib, "SDL_RenderClear")?;
            let render_texture: FnRenderTexture = load_sym(lib, "SDL_RenderTexture")?;
            let render_present: FnRenderPresent = load_sym(lib, "SDL_RenderPresent")?;
            let poll_event: FnPollEvent = load_sym(lib, "SDL_PollEvent")?;
            let start_text_input: Result<FnStartTextInput, _> = load_sym(lib, "SDL_StartTextInput");
            let hide_cursor: Result<FnHideCursor, _> = load_sym(lib, "SDL_HideCursor");
            let set_vsync: Result<FnSetRenderVSync, _> = load_sym(lib, "SDL_SetRenderVSync");
            let set_logical: Result<FnSetLogicalPres, _> =
                load_sym(lib, "SDL_SetRenderLogicalPresentation");
            let convert_event_coords: Option<FnConvertEventCoords> =
                load_sym(lib, "SDL_ConvertEventToRenderCoordinates").ok();
            let destroy_texture: FnDestroy = load_sym(lib, "SDL_DestroyTexture")?;
            let destroy_renderer: FnDestroy = load_sym(lib, "SDL_DestroyRenderer")?;
            let destroy_window: FnDestroy = load_sym(lib, "SDL_DestroyWindow")?;
            let quit: FnQuit = load_sym(lib, "SDL_Quit")?;

            if !init(SDL_INIT_VIDEO) {
                dlclose(lib);
                return Err("SDL_Init(SDL_INIT_VIDEO) falhou (DISPLAY/WAYLAND_DISPLAY ativo?)".into());
            }

            let ctitle = CString::new(title).unwrap();
            let window = create_window(
                ctitle.as_ptr(),
                width as c_int,
                height as c_int,
                SDL_WINDOW_RESIZABLE,
            );
            if window.is_null() {
                quit();
                dlclose(lib);
                return Err("SDL_CreateWindow falhou".into());
            }

            let renderer = create_renderer(window, ptr::null());
            if renderer.is_null() {
                destroy_window(window);
                quit();
                dlclose(lib);
                return Err("SDL_CreateRenderer falhou".into());
            }

            // Prevent Wayland VSync frame-callback stalls under Hyprland tiling & keep exact 800x500 mapping!
            if let Ok(f) = set_vsync {
                let _ = f(renderer, 0);
            }
            if let Ok(f) = set_logical {
                let _ = f(
                    renderer,
                    width as c_int,
                    height as c_int,
                    SDL_LOGICAL_PRESENTATION_LETTERBOX,
                );
            }

            let texture = create_texture(
                renderer,
                SDL_PIXELFORMAT_ARGB8888,
                SDL_TEXTUREACCESS_STREAMING,
                width as c_int,
                height as c_int,
            );
            if texture.is_null() {
                destroy_renderer(renderer);
                destroy_window(window);
                quit();
                dlclose(lib);
                return Err("SDL_CreateTexture falhou".into());
            }

            if let Ok(f) = start_text_input {
                let _ = f(window);
            }
            if let Ok(f) = hide_cursor {
                let _ = f();
            }

            Ok(Self {
                lib,
                window,
                renderer,
                texture,
                width,
                update_texture,
                render_clear,
                render_texture,
                render_present,
                poll_event,
                convert_event_coords,
                destroy_texture,
                destroy_renderer,
                destroy_window,
                quit,
            })
        }
    }

    pub fn present(&self, argb_bytes: &[u8]) {
        unsafe {
            (self.update_texture)(
                self.texture,
                ptr::null(),
                argb_bytes.as_ptr().cast(),
                (self.width * 4) as c_int,
            );
            (self.render_clear)(self.renderer);
            (self.render_texture)(self.renderer, self.texture, ptr::null(), ptr::null());
            (self.render_present)(self.renderer);
        }
    }

    /// Pumps all pending SDL3 events, pushing mouse & keyboard events into `out_events`.
    /// Returns `true` if the user closed the window or pressed Escape.
    pub fn poll_events(&self, out_events: &mut Vec<InputEvent>) -> bool {
        let mut ev = [0u8; 128];
        let mut pending_move: Option<(i32, i32)> = None;

        unsafe {
            while (self.poll_event)(ev.as_mut_ptr()) {
                if let Some(conv) = self.convert_event_coords {
                    let _ = conv(self.renderer, ev.as_mut_ptr());
                }
                let ev_type = u32::from_le_bytes([ev[0], ev[1], ev[2], ev[3]]);
                match ev_type {
                    SDL_EVENT_QUIT => return true,
                    SDL_EVENT_KEY_DOWN => {
                        let key = u32::from_le_bytes([ev[28], ev[29], ev[30], ev[31]]);
                        let kmod = u16::from_le_bytes([ev[32], ev[33]]);
                        if key == SDLK_ESCAPE {
                            return true;
                        }
                        if key == SDLK_RETURN {
                            out_events.push(InputEvent {
                                kind: INPUT_EV_KEY,
                                code: b'\n' as u16,
                                ..Default::default()
                            });
                        } else if key == SDLK_BACKSPACE {
                            out_events.push(InputEvent {
                                kind: INPUT_EV_KEY,
                                code: 0x08,
                                ..Default::default()
                            });
                        } else if (kmod & 0x00C0) != 0 && key == (b'c' as u32) {
                            // Ctrl+C inside window
                            return true;
                        }
                    }
                    SDL_EVENT_TEXT_INPUT => {
                        let text_ptr =
                            u64::from_le_bytes(ev[24..32].try_into().unwrap()) as *const c_char;
                        if !text_ptr.is_null() {
                            if let Ok(s) = CStr::from_ptr(text_ptr).to_str() {
                                for b in s.bytes() {
                                    if (0x20..=0x7E).contains(&b) {
                                        out_events.push(InputEvent {
                                            kind: INPUT_EV_KEY,
                                            code: b as u16,
                                            ..Default::default()
                                        });
                                    }
                                }
                            }
                        }
                    }
                    SDL_EVENT_MOUSE_MOTION => {
                        let x = f32::from_le_bytes(ev[28..32].try_into().unwrap()) as i32;
                        let y = f32::from_le_bytes(ev[32..36].try_into().unwrap()) as i32;
                        // Coalesce burst mouse moves so dragging stays silky smooth!
                        pending_move = Some((x, y));
                    }
                    SDL_EVENT_MOUSE_BUTTON_DOWN => {
                        if let Some((mx, my)) = pending_move.take() {
                            out_events.push(InputEvent {
                                kind: INPUT_EV_MOUSE_MOVE,
                                code: 0,
                                x: mx,
                                y: my,
                                _pad: 0,
                            });
                        }
                        let btn = ev[24] as u16;
                        let x = f32::from_le_bytes(ev[28..32].try_into().unwrap()) as i32;
                        let y = f32::from_le_bytes(ev[32..36].try_into().unwrap()) as i32;
                        out_events.push(InputEvent {
                            kind: INPUT_EV_MOUSE_DOWN,
                            code: btn,
                            x,
                            y,
                            _pad: 0,
                        });
                    }
                    SDL_EVENT_MOUSE_BUTTON_UP => {
                        if let Some((mx, my)) = pending_move.take() {
                            out_events.push(InputEvent {
                                kind: INPUT_EV_MOUSE_MOVE,
                                code: 0,
                                x: mx,
                                y: my,
                                _pad: 0,
                            });
                        }
                        let btn = ev[24] as u16;
                        let x = f32::from_le_bytes(ev[28..32].try_into().unwrap()) as i32;
                        let y = f32::from_le_bytes(ev[32..36].try_into().unwrap()) as i32;
                        out_events.push(InputEvent {
                            kind: INPUT_EV_MOUSE_UP,
                            code: btn,
                            x,
                            y,
                            _pad: 0,
                        });
                    }
                    _ => {}
                }
            }
        }

        if let Some((mx, my)) = pending_move {
            out_events.push(InputEvent {
                kind: INPUT_EV_MOUSE_MOVE,
                code: 0,
                x: mx,
                y: my,
                _pad: 0,
            });
        }
        false
    }
}

impl Drop for LiveWindow {
    fn drop(&mut self) {
        unsafe {
            (self.destroy_texture)(self.texture);
            (self.destroy_renderer)(self.renderer);
            (self.destroy_window)(self.window);
            (self.quit)();
            dlclose(self.lib);
        }
    }
}
