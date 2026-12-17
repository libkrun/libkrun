/*
 * ./snapshot capture <snapshot_dir> <rootfs_dir>
 * ./snapshot restore <snapshot_dir> <rootfs_dir>
 *
 * Use the same rootfs for both invocations. On restore the counter continues
 * from the captured value. Requires macOS/HVF and a guest with /bin/sh.
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libkrun.h>
#include <libkrun_init.h>

static void check(KrunError err, const char *operation)
{
    if (err) {
        fprintf(stderr, "%s failed (code %u)\n", operation, krun_error_code(err));
        krun_error_destroy(err);
        exit(EXIT_FAILURE);
    }
}

struct trigger_args {
    KrunVmmHandle handle;
    const char *dir;
};

static void *trigger_snapshot(void *arg)
{
    struct trigger_args *args = arg;
    KrunError err = NULL;

    /* Allow the guest to boot and start counting before capture. */
    sleep(5);
    krun_vmm_handle_snapshot(args->handle, KRUN_STR(args->dir), 0, &err);
    check(err, "snapshot");
    krun_vmm_handle_destroy(args->handle);
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc != 4 || (strcmp(argv[1], "capture") && strcmp(argv[1], "restore"))) {
        fprintf(stderr, "usage: %s capture|restore <snapshot_dir> <rootfs_dir>\n", argv[0]);
        return EXIT_FAILURE;
    }
    const int restore = !strcmp(argv[1], "restore");
    KrunError err = NULL;
    KrunInitError init_err = NULL;
    KrunPayload payload = krun_payload_load_krunfw(&err);
    check(err, "load_krunfw");

    KrunInitBuilder init = krun_init_config_builder();
    krun_init_builder_arg(&init, KRUN_STR("/bin/sh"));
    krun_init_builder_arg(&init, KRUN_STR("-c"));
    krun_init_builder_arg(&init, KRUN_STR("i=0; while :; do echo tick $i; i=$((i+1)); sleep 1; done"));
    krun_init_builder_workdir(&init, KRUN_STR("/"));
    KrunFsOverlay overlay = krun_fs_overlay_new();
    krun_init_config_apply(krun_init_builder_build(&init), overlay, payload, &init_err);
    if (init_err) {
        fprintf(stderr, "init failed (code %u)\n", krun_init_error_code(init_err));
        krun_init_error_destroy(init_err);
        return EXIT_FAILURE;
    }

    KrunDeviceManager devices = krun_mmio_device_manager_new();
    KrunFsDevice fs = krun_fs_device_new(KRUN_STR("/dev/root"), KRUN_STR(argv[3]), &err);
    check(err, "rootfs");
    krun_fs_device_set_overlay(fs, overlay);
    krun_device_manager_add(devices, fs);
    KrunConsoleBuilder console = krun_console_device_builder();
    krun_console_builder_add_default_console(console, STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO, &err);
    check(err, "add_default_console");
    KrunConsoleDevice dev = krun_console_builder_build(console, &err);
    check(err, "console");
    krun_device_manager_add(devices, dev);

    KrunVmmBuilder builder = krun_vmm_builder_new();
    krun_vmm_builder_vcpus(&builder, 1, &err);
    check(err, "vcpus");
    krun_vmm_builder_ram_mib(&builder, 512, &err);
    check(err, "ram_mib");
    krun_vmm_builder_payload(&builder, payload);
    krun_vmm_builder_devices(&builder, devices);
    if (restore) {
        krun_vmm_builder_restore_from(&builder, KRUN_STR(argv[2]), &err);
        check(err, "restore_from");
    }
    KrunVmm vm = krun_vmm_builder_build(&builder, &err);
    check(err, "build");

    if (!restore) {
        /* The control thread needs the handle while the main thread runs the VM. */
        static struct trigger_args args;
        args.handle = krun_vmm_handle(vm, &err);
        check(err, "handle");
        args.dir = argv[2];
        pthread_t thread;
        int rc = pthread_create(&thread, NULL, trigger_snapshot, &args);
        if (rc) {
            fprintf(stderr, "pthread_create: %s\n", strerror(rc));
            return EXIT_FAILURE;
        }
        pthread_detach(thread);
    }
    krun_vmm_run(vm);
    return EXIT_FAILURE;
}
