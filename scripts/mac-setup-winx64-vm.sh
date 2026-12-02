#!/usr/bin/env bash
# mac-setup-winx64-vm.sh
# Helper for Apple Silicon (arm64) macOS to create and run an isolated
# Windows 10/11 x86_64 VM using QEMU (for Intel Pin 3.28 + TOMWare v2 testing).
#
# Usage:
#   1) Install QEMU:       brew install qemu
#   2) Create disk image:  ./scripts/mac-setup-winx64-vm.sh init
#   3) Install Windows:    ./scripts/mac-setup-winx64-vm.sh install /path/to/Windows_x64.iso
#   4) Take clean snapshot (inside QEMU monitor: savevm clean_snap)
#   5) Run isolated (NO network — mandatory for malware!):
#                          ./scripts/mac-setup-winx64-vm.sh run-isolated

set -euo pipefail

VM_DIR="${HOME}/TOMWare-Win64-VM"
DISK_IMG="${VM_DIR}/win10_x64.qcow2"
DISK_SIZE="60G"
RAM_MB="6144"
CPUS="4"

cmd="${1:-help}"

check_qemu() {
  if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
    echo "ERROR: qemu-system-x86_64 not found."
    echo "Install it first with:  brew install qemu"
    echo "(Alternative GUI on Apple Silicon: install UTM from https://mac.getutm.app/ and choose 'Emulate -> Windows x64')"
    exit 1
  fi
}

case "$cmd" in
  init)
    check_qemu
    mkdir -p "$VM_DIR"
    if [[ -f "$DISK_IMG" ]]; then
      echo "Disk image already exists: $DISK_IMG"
    else
      qemu-img create -f qcow2 "$DISK_IMG" "$DISK_SIZE"
      echo "Created $DISK_IMG ($DISK_SIZE)"
    fi
    ;;

  install)
    check_qemu
    ISO_PATH="${2:-}"
    if [[ -z "$ISO_PATH" || ! -f "$ISO_PATH" ]]; then
      echo "Usage: $0 install /path/to/Windows_x64.iso"
      exit 1
    fi
    [[ -f "$DISK_IMG" ]] || qemu-img create -f qcow2 "$DISK_IMG" "$DISK_SIZE"
    echo "Starting Windows x64 installer (emulated x86_64 on Apple Silicon)..."
    qemu-system-x86_64 \
      -machine q35 \
      -cpu qemu64,+ssse3,+sse4.1,+sse4.2,+popcnt \
      -smp "$CPUS" \
      -m "$RAM_MB" \
      -drive file="$DISK_IMG",format=qcow2,if=ide \
      -cdrom "$ISO_PATH" \
      -boot d \
      -vga std \
      -usb -device usb-tablet \
      -nic user,model=e1000
    ;;

  run-isolated)
    check_qemu
    if [[ ! -f "$DISK_IMG" ]]; then
      echo "ERROR: Disk image not found at $DISK_IMG. Run '$0 init' and '$0 install <iso>' first."
      exit 1
    fi
    echo "Starting ISOLATED Windows x64 VM (NETWORK DISABLED — safe for malware lab)..."
    qemu-system-x86_64 \
      -machine q35 \
      -cpu qemu64,+ssse3,+sse4.1,+sse4.2,+popcnt \
      -smp "$CPUS" \
      -m "$RAM_MB" \
      -drive file="$DISK_IMG",format=qcow2,if=ide \
      -vga std \
      -usb -device usb-tablet \
      -nic none
    ;;

  *)
    echo "TOMWare v2 — macOS Apple Silicon Windows x64 VM Helper"
    echo "Commands:"
    echo "  $0 init                        Create 60GB QCOW2 disk in $VM_DIR"
    echo "  $0 install <Windows_x64.iso>   Boot Windows x64 ISO installer"
    echo "  $0 run-isolated                Boot VM with network DISABLED (for malware tests)"
    ;;
esac
