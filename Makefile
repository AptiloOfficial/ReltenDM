reltendm: reltendm.c
	gcc -O2 -Wall reltendm.c -o reltendm $$(pkg-config --cflags --libs gtk+-3.0 wayland-client) -lpam
