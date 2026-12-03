const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const decoder = b.addTranslateC(.{
        .root_source_file = b.path("src/lama/disassembler.h"),
        .target = target,
        .optimize = optimize,
    });
    const root = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    root.addImport("lama_disassembler", decoder.createModule());
    root.addCSourceFile(.{ .file = b.path("src/lama/byterun.c"), .flags = &.{ "-std=c11" } });
    root.addCSourceFiles(.{
        .files = &.{ "runtime/runtime.c", "runtime/gc.c" },
        .flags = &.{ "-std=c11", "-DLAMA_ENV", "-Wno-shift-negative-value", "-fno-omit-frame-pointer" },
    });
    root.addCSourceFile(.{ .file = b.path("runtime/printf.S"), .flags = &.{} });
    const exe = b.addExecutable(.{ .name = "vm4", .root_module = root });
    b.installArtifact(exe);
    const run = b.addRunArtifact(exe);
    run.addPassthruArgs();
    b.step("run", "Verify and execute Lama bytecode").dependOn(&run.step);
}
