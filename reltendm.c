/*
 * ReltenDM — минимальный display manager (демон + GTK3 greeter в cage).
 *
 * Сборка:
 *   gcc -O2 -Wall reltendm.c -o reltendm $(pkg-config --cflags --libs gtk+-3.0) -lpam
 *
 * Режимы:
 *   reltendm            — демон (root): PAM, VT, запуск greeter и сессии
 *   reltendm --greeter  — экран входа (запускается демоном внутри cage)
 *
 * Сессия: reltende-session, reltencompositor или labwc.
 */
#define _GNU_SOURCE
#include <security/pam_appl.h>
#include <linux/vt.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <pwd.h>
#include <sys/stat.h>
#include <grp.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gtk/gtk.h>
#include <gdk/gdkwayland.h>

#define PAM_SERVICE "reltendm"

/* надписи по языку системы: русский при ru_*, иначе английский */
static const char *L(const char *ru, const char *en)
{
    const char *l = getenv("LC_ALL");
    if (!l || !*l) l = getenv("LC_MESSAGES");
    if (!l || !*l) l = getenv("LANG");
    return l && g_str_has_prefix(l, "ru") ? ru : en;
}

#define CONF  "/etc/reltendm.conf"           /* пишет настройки ReltenDE (через polkit) */
#define STATE "/var/cache/reltendm.state"    /* последний пользователь и сессия */

static char *kf_get(const char *file, const char *group, const char *key, const char *def)
{
    GKeyFile *k = g_key_file_new();
    char *v = NULL;
    if (g_key_file_load_from_file(k, file, G_KEY_FILE_NONE, NULL))
        v = g_key_file_get_string(k, group, key, NULL);
    g_key_file_free(k);
    return v && *v ? v : (g_free(v), g_strdup(def));
}

static const char *SESSION_DIRS[] = { "/usr/local/share/wayland-sessions", "/usr/share/wayland-sessions", NULL };

/* Команду берём только из файлов сессий: от greeter приходит лишь имя файла. */
static char *session_exec(const char *id, char **desktop)
{
    if (!*id || strchr(id, '/')) return NULL;
    for (int i = 0; SESSION_DIRS[i]; i++) {
        char *f = g_strdup_printf("%s/%s.desktop", SESSION_DIRS[i], id);
        char *exec = kf_get(f, "Desktop Entry", "Exec", "");
        if (*exec) {
            char *n = kf_get(f, "Desktop Entry", "DesktopNames", id);
            g_strdelimit(n, ";", ':');
            *desktop = g_strcanon(n, G_CSET_a_2_z G_CSET_A_2_Z G_CSET_DIGITS ":-_", '_');
            g_free(f);
            return exec;
        }
        g_free(exec);
        g_free(f);
    }
    return NULL;
}

/* ====================================================================
 *                               ДЕМОН
 * ==================================================================== */

typedef struct {
    pam_handle_t *h;
    struct pam_conv conv;
    const char *pass;   /* валиден только во время pam_authenticate */
    int opened;
} Pam;

static int conv_fn(int n, const struct pam_message **msg,
                   struct pam_response **resp, void *data)
{
    Pam *p = data;
    struct pam_response *r = calloc(n, sizeof *r);
    if (!r) return PAM_BUF_ERR;
    for (int i = 0; i < n; i++) {
        if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF) {
            if (!p->pass) goto fail;
            r[i].resp = strdup(p->pass);
        }
    }
    *resp = r;
    return PAM_SUCCESS;
fail:
    free(r);
    return PAM_CONV_ERR;
}

static int pam_begin(Pam *p, const char *user, int vt)
{
    char tty[16];
    memset(p, 0, sizeof *p);
    p->conv.conv = conv_fn;
    p->conv.appdata_ptr = p;
    if (pam_start(PAM_SERVICE, user, &p->conv, &p->h) != PAM_SUCCESS)
        return -1;
    snprintf(tty, sizeof tty, "tty%d", vt);
    pam_set_item(p->h, PAM_TTY, tty);
    return 0;
}

static int pam_auth(Pam *p, const char *pass)
{
    p->pass = pass;
    int r = pam_authenticate(p->h, 0);
    if (r == PAM_SUCCESS) r = pam_acct_mgmt(p->h, 0);
    p->pass = NULL;
    return r == PAM_SUCCESS ? 0 : -1;
}

/* Открывает сессию в logind (через pam_systemd) */
static int pam_open(Pam *p, const char *type, const char *class, int vt)
{
    char b[64];
    snprintf(b, sizeof b, "XDG_SESSION_TYPE=%s", type);  pam_putenv(p->h, b);
    snprintf(b, sizeof b, "XDG_SESSION_CLASS=%s", class); pam_putenv(p->h, b);
    snprintf(b, sizeof b, "XDG_VTNR=%d", vt);             pam_putenv(p->h, b);
    pam_putenv(p->h, "XDG_SEAT=seat0");

    if (pam_setcred(p->h, PAM_ESTABLISH_CRED) != PAM_SUCCESS) return -1;
    if (pam_open_session(p->h, 0) != PAM_SUCCESS) {
        pam_setcred(p->h, PAM_DELETE_CRED);
        return -1;
    }
    p->opened = 1;
    return 0;
}

static void pam_finish(Pam *p)
{
    if (!p->h) return;
    if (p->opened) {
        pam_close_session(p->h, 0);
        pam_setcred(p->h, PAM_DELETE_CRED);
    }
    pam_end(p->h, PAM_SUCCESS);
    p->h = NULL;
}

static void switch_vt(int vt)
{
    int fd = open("/dev/tty0", O_RDWR | O_CLOEXEC);
    if (fd < 0) return;
    ioctl(fd, VT_ACTIVATE, vt);
    ioctl(fd, VT_WAITACTIVE, vt);
    close(fd);

    /* очищаем консоль, чтобы между экраном входа и сессией не мелькали логи */
    char tty[16];
    snprintf(tty, sizeof tty, "/dev/tty%d", vt);
    int t = open(tty, O_WRONLY | O_NOCTTY | O_CLOEXEC);
    if (t < 0) return;
    static const char clr[] = "\033[2J\033[3J\033[H\033[?25l";
    if (write(t, clr, sizeof clr - 1) < 0) perror("reltendm: очистка tty");
    close(t);
}

/* Запускает команду от имени user внутри уже открытой PAM-сессии.
 * fd >= 0 — сокет, который передаётся greeter'у через RELTENDM_FD. */
static pid_t spawn(Pam *p, const char *user, const char *cmd, int fd)
{
    static const char *keep[] = {
        "LANG", "LC_ALL", "WLR_RENDERER", "WLR_NO_HARDWARE_CURSORS",
        "XCURSOR_THEME", "XCURSOR_SIZE", "XKB_DEFAULT_LAYOUT", "XKB_DEFAULT_OPTIONS", NULL
    };
    struct passwd *pw = getpwnam(user);
    if (!pw) return -1;

    char **penv = pam_getenvlist(p->h);   /* XDG_RUNTIME_DIR, XDG_SESSION_ID... */
    pid_t pid = fork();
    if (pid < 0) return -1;

    if (pid > 0) {
        for (char **e = penv; e && *e; e++) free(*e);
        free(penv);
        return pid;
    }

    /* ---- потомок ---- */
    setsid();

    char *saved[16] = { 0 };
    for (int i = 0; keep[i]; i++) {
        const char *v = getenv(keep[i]);
        saved[i] = v ? strdup(v) : NULL;
    }

    if (initgroups(pw->pw_name, pw->pw_gid) || setgid(pw->pw_gid) || setuid(pw->pw_uid))
        _exit(1);

    clearenv();
    for (char **e = penv; e && *e; e++) putenv(*e);
    for (int i = 0; keep[i]; i++)
        if (saved[i]) setenv(keep[i], saved[i], 1);

    setenv("HOME", pw->pw_dir, 1);
    setenv("USER", pw->pw_name, 1);
    setenv("LOGNAME", pw->pw_name, 1);
    setenv("SHELL", pw->pw_shell, 1);
    setenv("PATH", "/usr/local/bin:/usr/bin:/bin", 1);

    if (fd >= 0) {
        char b[16];
        snprintf(b, sizeof b, "%d", fd);
        setenv("RELTENDM_FD", b, 1);
    }

    if (!getenv("XDG_RUNTIME_DIR")) {
        fprintf(stderr, "reltendm: нет XDG_RUNTIME_DIR — проверьте pam_systemd в /etc/pam.d/%s\n", PAM_SERVICE);
        _exit(1);
    }
    if (chdir(pw->pw_dir)) chdir("/");

    int nul = open("/dev/null", O_RDWR);
    if (nul >= 0) { dup2(nul, 0); if (nul > 2) close(nul); }

    execl("/bin/sh", "sh", "-lc", cmd, (char *)NULL);
    _exit(127);
}

/* Ждём завершения; если не успел — убиваем всю группу */
static void reap(pid_t pid, int secs)
{
    for (int i = 0; i < secs * 10; i++) {
        if (waitpid(pid, NULL, WNOHANG) != 0) return;
        usleep(100000);
    }
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
}

static pid_t session_child;
static void stop_child(int sig) { (void)sig; if (session_child > 0) kill(-session_child, SIGKILL); }

/* PAM-сессию открываем в отдельном процессе: pam_systemd переносит вызывающий
 * процесс в сессию logind, и из самого демона вторая сессия уже не создаётся. */
static pid_t run_session(Pam *p, const char *class, const char *user,
                         const char *cmd, int fd, int parent_fd, int vt)
{
    pid_t pid = fork();
    if (pid != 0) return pid;

    if (parent_fd >= 0) close(parent_fd);
    signal(SIGTERM, stop_child);
    if (pam_open(p, "wayland", class, vt)) {
        fprintf(stderr, "reltendm: pam_open_session для '%s' не удался\n", user);
        _exit(1);
    }
    session_child = spawn(p, user, cmd, fd);
    if (fd >= 0) close(fd);
    int st = 0;
    if (session_child > 0)
        while (waitpid(session_child, &st, 0) < 0 && errno == EINTR) ;
    fprintf(stderr, "reltendm: сессия '%s' (%s) завершилась, статус %d\n", user, class,
            WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
    pam_finish(p);
    _exit(0);
}

/* Принимает от greeter "user\0pass\0", проверяет через PAM.
 * Возвращает 1 при успехе (up — открытый PAM-хэндл, user — имя), 0 если greeter умер. */
static int auth_loop(int fd, Pam *up, char *user, size_t usz, char *sid, size_t ssz, int vt)
{
    char buf[1024];

    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf - 1);
        if (n <= 0) return 0;
        buf[n] = 0;

        char *u = buf;
        size_t ul = strnlen(u, n);
        int ok = 0;

        if (ul + 1 < (size_t)n && ul > 0 && ul < usz) {
            char *pass = u + ul + 1;
            char *end = pass + strlen(pass) + 1;       /* buf[n] = 0, выхода за буфер нет */
            g_strlcpy(sid, end < buf + n ? end : "", ssz);
            if (pam_begin(up, u, vt) == 0) {
                ok = pam_auth(up, pass) == 0;
                if (ok) snprintf(user, usz, "%s", u);
                else    pam_finish(up);
            }
        }
        explicit_bzero(buf, sizeof buf);

        if (write(fd, ok ? "OK" : "NO", 2) != 2) { if (ok) pam_finish(up); return 0; }
        if (ok) return 1;
    }
}

static int daemon_main(void)
{
    const char *gu   = getenv("RELTENDM_GREETER_USER") ?: "reltendm";
    /* Первое, что установлено: reltende-session, reltencompositor, labwc */
    const char *sess = getenv("RELTENDM_SESSION") ?:
        "$(command -v reltende-session || command -v reltencompositor || echo labwc)";
    int vt           = getenv("RELTENDM_VT") ? atoi(getenv("RELTENDM_VT")) : 1;

    char self[512];
    ssize_t l = readlink("/proc/self/exe", self, sizeof self - 1);
    if (l < 0) { perror("readlink"); return 1; }
    self[l] = 0;

    char gcmd[1024], scmd[768];
    snprintf(gcmd, sizeof gcmd, "exec cage -s -- '%s' --greeter", self);
    snprintf(scmd, sizeof scmd,
             "exec env XDG_CURRENT_DESKTOP=ReltenDE XDG_SESSION_DESKTOP=ReltenDE "
             "XDG_SESSION_TYPE=wayland %s", sess);

    signal(SIGPIPE, SIG_IGN);

    for (;;) {
        Pam gp, up;
        char user[256] = "", sid[128] = "";
        int sv[2];

        memset(&up, 0, sizeof up);
        switch_vt(vt);

        char *lay = kf_get(CONF, "greeter", "layouts", "us,ru");
        setenv("XKB_DEFAULT_LAYOUT", lay, 1);
        setenv("XKB_DEFAULT_OPTIONS", "grp:alt_shift_toggle", 1);
        g_free(lay);

        if (pam_begin(&gp, gu, vt)) {
            fprintf(stderr, "reltendm: ошибка PAM для пользователя '%s'\n", gu);
            sleep(5);
            continue;
        }
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) { perror("socketpair"); pam_finish(&gp); sleep(5); continue; }
        fcntl(sv[0], F_SETFD, FD_CLOEXEC);

        pid_t gpid = run_session(&gp, "greeter", gu, gcmd, sv[1], sv[0], vt);
        close(sv[1]);

        int logged = 0;
        if (gpid > 0) {
            logged = auth_loop(sv[0], &up, user, sizeof user, sid, sizeof sid, vt);
            close(sv[0]);
            reap(gpid, logged ? 5 : 1);
        } else {
            close(sv[0]);
        }
        pam_finish(&gp);

        if (!logged) { sleep(1); continue; }

        /* ---- пользовательская сессия ---- */
        switch_vt(vt);
        GKeyFile *st = g_key_file_new();
        g_key_file_set_string(st, "last", "user", user);
        g_key_file_set_string(st, "last", "session", sid);
        g_key_file_save_to_file(st, STATE, NULL);
        g_key_file_free(st);
        chmod(STATE, 0644);

        char *desktop = NULL, *exec = session_exec(sid, &desktop);
        char *cmd = exec ? g_strdup_printf("exec env XDG_CURRENT_DESKTOP=%s XDG_SESSION_DESKTOP=%s "
                                           "XDG_SESSION_TYPE=wayland %s", desktop, sid, exec)
                         : g_strdup(scmd);
        pid_t spid = run_session(&up, "user", user, cmd, -1, -1, vt);
        g_free(cmd); g_free(exec); g_free(desktop);
        if (spid > 0)
            while (waitpid(spid, NULL, 0) < 0 && errno == EINTR) ;
        pam_finish(&up);
    }
}

/* ====================================================================
 *                               GREETER
 * ==================================================================== */

typedef struct {
    GtkWidget *user, *pass, *status, *session, *layout, *caps;
    char **layouts;
    int fd;
} UI;

static void attempt(UI *ui)
{
    const char *u = gtk_entry_get_text(GTK_ENTRY(gtk_bin_get_child(GTK_BIN(ui->user))));
    const char *sid = gtk_combo_box_get_active_id(GTK_COMBO_BOX(ui->session));
    if (!sid) sid = "";
    const char *p = gtk_entry_get_text(GTK_ENTRY(ui->pass));
    char buf[1024];
    size_t ul = strlen(u), pl = strlen(p), sl = strlen(sid);

    if (!ul || !pl) {
        gtk_label_set_text(GTK_LABEL(ui->status), L("Введите имя и пароль", "Enter username and password"));
        return;
    }
    if (ul + pl + sl + 4 > sizeof buf) {
        gtk_label_set_text(GTK_LABEL(ui->status), L("Слишком длинные данные", "Input is too long"));
        return;
    }

    gtk_label_set_text(GTK_LABEL(ui->status), L("Проверка…", "Checking…"));
    while (gtk_events_pending()) gtk_main_iteration();

    memcpy(buf, u, ul + 1);
    memcpy(buf + ul + 1, p, pl + 1);
    memcpy(buf + ul + pl + 2, sid, sl + 1);
    ssize_t w = write(ui->fd, buf, ul + pl + sl + 3);
    explicit_bzero(buf, sizeof buf);

    char reply[2] = { 0 };
    ssize_t r = (w > 0) ? read(ui->fd, reply, 2) : -1;

    if (r == 2 && !memcmp(reply, "OK", 2)) {
        gtk_label_set_text(GTK_LABEL(ui->status), L("Запуск…", "Starting…"));
        gtk_main_quit();
        return;
    }
    gtk_entry_set_text(GTK_ENTRY(ui->pass), "");
    gtk_label_set_text(GTK_LABEL(ui->status),
                       r <= 0 ? L("Нет связи с демоном", "Lost connection to the service") : L("Неверное имя или пароль", "Wrong username or password"));
    gtk_widget_grab_focus(ui->pass);
}

static void on_login(GtkWidget *w, gpointer d)    { (void)w; attempt(d); }
static void on_user_enter(GtkWidget *w, gpointer d) { (void)w; gtk_widget_grab_focus(((UI *)d)->pass); }
static void on_power(GtkWidget *w, gpointer cmd)  { (void)w; g_spawn_command_line_async(cmd, NULL); }

static void add_class(GtkWidget *w, const char *c)
{
    gtk_style_context_add_class(gtk_widget_get_style_context(w), c);
}

static void on_user_picked(GtkComboBox *c, gpointer d)
{
    if (gtk_combo_box_get_active(c) >= 0) gtk_widget_grab_focus(((UI *)d)->pass);
}

/* Раскладку переключает cage (Alt+Shift). GTK3 не сообщает номер раскладки,
 * поэтому слушаем wl_keyboard сами: событие modifiers приходит сразу. */
static void show_layout(UI *ui, guint group)
{
    if (group >= g_strv_length(ui->layouts)) return;
    char *t = g_ascii_strup(ui->layouts[group], -1);
    gtk_label_set_text(GTK_LABEL(ui->layout), t);
    g_free(t);
}

static void kb_keymap(void *d, struct wl_keyboard *k, uint32_t fmt, int32_t fd, uint32_t size) { close(fd); }
static void kb_enter(void *d, struct wl_keyboard *k, uint32_t serial, struct wl_surface *s, struct wl_array *keys) {}
static void kb_leave(void *d, struct wl_keyboard *k, uint32_t serial, struct wl_surface *s) {}
static void kb_key(void *d, struct wl_keyboard *k, uint32_t serial, uint32_t time, uint32_t key, uint32_t state) {}
static void kb_mods(void *d, struct wl_keyboard *k, uint32_t serial, uint32_t dep, uint32_t lat,
                    uint32_t lock, uint32_t group) { show_layout(d, group); }
static const struct wl_keyboard_listener kb_listener = {
    .keymap = kb_keymap, .enter = kb_enter, .leave = kb_leave, .key = kb_key, .modifiers = kb_mods
};

static void reg_global(void *d, struct wl_registry *r, uint32_t name, const char *iface, uint32_t ver)
{
    if (strcmp(iface, wl_seat_interface.name)) return;
    struct wl_seat *seat = wl_registry_bind(r, name, &wl_seat_interface, 1);
    wl_keyboard_add_listener(wl_seat_get_keyboard(seat), &kb_listener, d);
}
static void reg_remove(void *d, struct wl_registry *r, uint32_t name) {}
static const struct wl_registry_listener reg_listener = { reg_global, reg_remove };

static void watch_layout(UI *ui)
{
    GdkDisplay *dpy = gdk_display_get_default();
    if (!GDK_IS_WAYLAND_DISPLAY(dpy)) return;
    struct wl_display *wl = gdk_wayland_display_get_wl_display(dpy);
    wl_registry_add_listener(wl_display_get_registry(wl), &reg_listener, ui);
    wl_display_roundtrip(wl);
}

static void on_caps(GdkKeymap *k, gpointer d)
{
    gtk_label_set_text(GTK_LABEL(((UI *)d)->caps),
                       gdk_keymap_get_caps_lock_state(k) ? L("Включён Caps Lock", "Caps Lock is on") : "");
}

static void fill_users(GtkComboBoxText *c)
{
    struct passwd *pw;
    setpwent();
    while ((pw = getpwent()))
        if (pw->pw_uid >= 1000 && pw->pw_uid < 60000 &&
            !g_str_has_suffix(pw->pw_shell, "nologin") && !g_str_has_suffix(pw->pw_shell, "false"))
            gtk_combo_box_text_append(c, pw->pw_name, pw->pw_name);
    endpwent();
}

static void fill_sessions(GtkComboBoxText *c)
{
    gtk_combo_box_text_append(c, "", "ReltenDE");
    for (int i = 0; SESSION_DIRS[i]; i++) {
        GDir *dir = g_dir_open(SESSION_DIRS[i], 0, NULL);
        if (!dir) continue;
        const char *n;
        while ((n = g_dir_read_name(dir))) {
            if (!g_str_has_suffix(n, ".desktop") || !strcmp(n, "reltende.desktop")) continue;
            char *f = g_build_filename(SESSION_DIRS[i], n, NULL);
            char *id = g_strndup(n, strlen(n) - 8), *name = kf_get(f, "Desktop Entry", "Name", id);
            if (strcmp(name, "ReltenDE") && !gtk_combo_box_set_active_id(GTK_COMBO_BOX(c), id))
                gtk_combo_box_text_append(c, id, name);
            g_free(f); g_free(id); g_free(name);
        }
        g_dir_close(dir);
    }
}

static GtkWidget *clock_time, *clock_date;

static gboolean tick(gpointer d)
{
    GDateTime *now = g_date_time_new_now_local();
    char *t = g_date_time_format(now, "%H:%M"), *day = g_date_time_format(now, "%A, %-d %B");
    gtk_label_set_text(GTK_LABEL(clock_time), t);
    gtk_label_set_text(GTK_LABEL(clock_date), day);
    g_free(t); g_free(day);
    g_date_time_unref(now);
    return G_SOURCE_CONTINUE;
}

static GtkWidget *power_button(const char *label, const char *cmd)
{
    GtkWidget *b = gtk_button_new_from_icon_name(label, GTK_ICON_SIZE_LARGE_TOOLBAR);
    g_signal_connect(b, "clicked", G_CALLBACK(on_power), (gpointer)cmd);
    return b;
}

static int greeter_main(int argc, char **argv)
{
    const char *e = getenv("RELTENDM_FD");
    if (!e) { fprintf(stderr, "greeter: запускается демоном, а не вручную\n"); return 1; }

    static UI ui;
    ui.fd = atoi(e);

    setenv("GDK_BACKEND", "wayland", 1);
    gtk_init(&argc, &argv);

    GtkWidget *win = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_decorated(GTK_WINDOW(win), FALSE);
    gtk_window_fullscreen(GTK_WINDOW(win));
    g_signal_connect(win, "destroy", G_CALLBACK(gtk_main_quit), NULL);

    GtkWidget *overlay = gtk_overlay_new();
    gtk_container_add(GTK_CONTAINER(win), overlay);

    /* центр */
    GtkWidget *center = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_halign(center, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(center, GTK_ALIGN_CENTER);
    gtk_container_add(GTK_CONTAINER(overlay), center);

    char *show = kf_get(CONF, "greeter", "user_list", "true");
    char *last_user = kf_get(STATE, "last", "user", "");
    char *last_sess = kf_get(STATE, "last", "session", "");
    char *def_sess  = kf_get(CONF, "greeter", "session", "last");

    ui.user = gtk_combo_box_text_new_with_entry();
    if (strcmp(show, "false")) fill_users(GTK_COMBO_BOX_TEXT(ui.user));
    GtkWidget *uentry = gtk_bin_get_child(GTK_BIN(ui.user));
    gtk_entry_set_placeholder_text(GTK_ENTRY(uentry), L("Имя пользователя", "Username"));
    if (strcmp(show, "false")) gtk_entry_set_text(GTK_ENTRY(uentry), last_user);
    gtk_widget_set_size_request(ui.user, 320, 40);
    gtk_box_pack_start(GTK_BOX(center), ui.user, FALSE, FALSE, 0);

    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_pack_start(GTK_BOX(center), row, FALSE, FALSE, 0);

    ui.pass = gtk_entry_new();
    gtk_entry_set_visibility(GTK_ENTRY(ui.pass), FALSE);
    gtk_entry_set_placeholder_text(GTK_ENTRY(ui.pass), L("Пароль", "Password"));
    gtk_widget_set_size_request(ui.pass, 272, 40);
    gtk_box_pack_start(GTK_BOX(row), ui.pass, TRUE, TRUE, 0);

    GtkWidget *go = gtk_button_new_with_label("→");
    gtk_widget_set_size_request(go, 40, 40);
    gtk_box_pack_start(GTK_BOX(row), go, FALSE, FALSE, 0);

    ui.status = gtk_label_new("");
    add_class(ui.status, "status");
    gtk_box_pack_start(GTK_BOX(center), ui.status, FALSE, FALSE, 4);

    ui.session = gtk_combo_box_text_new();
    fill_sessions(GTK_COMBO_BOX_TEXT(ui.session));
    if (!gtk_combo_box_set_active_id(GTK_COMBO_BOX(ui.session),
                                     strcmp(def_sess, "last") ? def_sess : last_sess))
        gtk_combo_box_set_active(GTK_COMBO_BOX(ui.session), 0);
    gtk_box_pack_start(GTK_BOX(center), ui.session, FALSE, FALSE, 0);

    char *lay = kf_get(CONF, "greeter", "layouts", "us,ru");
    ui.layouts = g_strsplit(lay, ",", -1);
    char *first = g_ascii_strup(ui.layouts[0] ? ui.layouts[0] : "us", -1);
    ui.layout = gtk_label_new(first);
    ui.caps = gtk_label_new("");
    add_class(ui.caps, "status");
    gtk_box_pack_start(GTK_BOX(center), ui.layout, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(center), ui.caps, FALSE, FALSE, 0);
    watch_layout(&ui);
    GdkKeymap *km = gdk_keymap_get_for_display(gdk_display_get_default());
    g_signal_connect(km, "state-changed", G_CALLBACK(on_caps), &ui);
    on_caps(km, &ui);

    g_signal_connect(uentry, "activate", G_CALLBACK(on_user_enter), &ui);
    g_signal_connect(ui.user, "changed", G_CALLBACK(on_user_picked), &ui);
    g_signal_connect(ui.pass, "activate", G_CALLBACK(on_login), &ui);
    g_signal_connect(go, "clicked", G_CALLBACK(on_login), &ui);

    /* время и дата сверху, название системы снизу */
    GtkWidget *clock = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_halign(clock, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(clock, GTK_ALIGN_START);
    gtk_widget_set_margin_top(clock, 40);
    clock_time = gtk_label_new("");
    clock_date = gtk_label_new("");
    add_class(clock_time, "clock");
    add_class(clock_date, "date");
    gtk_box_pack_start(GTK_BOX(clock), clock_time, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(clock), clock_date, FALSE, FALSE, 0);
    gtk_overlay_add_overlay(GTK_OVERLAY(overlay), clock);
    tick(NULL);
    g_timeout_add_seconds(1, tick, NULL);

    GtkWidget *title = gtk_label_new("ReltenOS");
    add_class(title, "title");
    gtk_widget_set_halign(title, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(title, GTK_ALIGN_END);
    gtk_widget_set_margin_bottom(title, 24);
    gtk_overlay_add_overlay(GTK_OVERLAY(overlay), title);

    /* кнопки питания — внизу справа, поверх всего */
    GtkWidget *power = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_set_halign(power, GTK_ALIGN_END);
    gtk_widget_set_valign(power, GTK_ALIGN_END);
    gtk_widget_set_margin_end(power, 24);
    gtk_widget_set_margin_bottom(power, 24);
    gtk_box_pack_start(GTK_BOX(power), power_button("system-reboot-symbolic", "systemctl reboot"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(power), power_button("system-shutdown-symbolic", "systemctl poweroff"), FALSE, FALSE, 0);
    gtk_overlay_add_overlay(GTK_OVERLAY(overlay), power);

    char *bg = kf_get(CONF, "greeter", "background", "/usr/share/backgrounds/reltende/login.jpg");
    char *uri = g_filename_to_uri(bg, NULL, NULL);
    GtkCssProvider *prov = gtk_css_provider_new();
    char *css = g_strconcat(
        "window { background-color: #101a13; background-image: url(\"", uri ? uri : "", "\"); background-size: cover; background-position: center; }"
        "label { color: #e3efe2; font-size: 16px; }"
        ".title { font-size: 36px; font-weight: bold; color: #8fd694; }"
        ".clock { font-size: 72px; font-weight: 300; color: #eef7ec; text-shadow: 0 2px 8px rgba(0,0,0,0.6); }"
        ".date { font-size: 20px; color: #eef7ec; text-shadow: 0 1px 4px rgba(0,0,0,0.6); }"
        ".status { color: #f38ba8; }"
        "entry { background-color: rgba(22,34,26,0.92); color: #e3efe2;"
        "        border: 1px solid #33473a; border-radius: 8px; padding: 8px 12px; font-size: 16px; }"
        "entry:focus { border-color: #8fd694; box-shadow: none; }"
        "button { background-image: none; background-color: #4c9a5f; color: #ffffff; box-shadow: none; text-shadow: none;"
        "         border: none; border-radius: 8px; font-size: 18px; font-weight: bold; }"
        "button:hover { background-color: #5fb374; }"
        "button image { color: #ffffff; padding: 2px 10px; }"
        "button label, button arrow, cellview { color: #ffffff; }"
        "menu { background-color: #1c2b21; } menuitem:hover { background-color: #4c9a5f; }", NULL);
    gtk_css_provider_load_from_data(prov, css, -1, NULL);
    gtk_style_context_add_provider_for_screen(gdk_screen_get_default(),
        GTK_STYLE_PROVIDER(prov), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(prov);

    gtk_widget_show_all(win);
    gtk_widget_grab_focus(*gtk_entry_get_text(GTK_ENTRY(uentry)) ? ui.pass : uentry);
    gtk_main();
    return 0;
}

/* ====================================================================
 *                                MAIN
 * ==================================================================== */

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--greeter"))
        return greeter_main(argc, argv);

    if (geteuid() != 0) {
        fprintf(stderr, "reltendm: демон нужно запускать от root (через systemd)\n");
        return 1;
    }
    return daemon_main();
}
