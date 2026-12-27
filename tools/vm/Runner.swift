// Build for an Apple-silicon macOS host. No networking, shares or writable disk.
import Darwin
import Foundation
import Virtualization


@MainActor
private final class Runner: NSObject, VZVirtualMachineDelegate {
    private var vm: VZVirtualMachine?

    private func watchParent(_ parent: pid_t) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in
            if getppid() != parent { Darwin.exit(4) }
            self?.watchParent(parent)
        }
    }

    func start(root: URL) throws {
        let parent = getppid()
        guard parent > 1 else { Darwin.exit(2) }
        watchParent(parent)
        let c = VZVirtualMachineConfiguration()
        c.cpuCount = min(4, ProcessInfo.processInfo.activeProcessorCount)
        c.memorySize = 8 * 1024 * 1024 * 1024
        let loader = VZLinuxBootLoader(kernelURL: root.appendingPathComponent("vmlinuz"))
        loader.initialRamdiskURL = root.appendingPathComponent("initrd.img")
        loader.commandLine = "root=/dev/vda rootfstype=ext4 ro quiet console=tty0 init=/usr/local/sbin/analizator-vm-init"
        c.bootLoader = loader
        let disk = try VZDiskImageStorageDeviceAttachment(
            url: root.appendingPathComponent("root.raw"), readOnly: true)
        c.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: disk)]
        let port = VZVirtioConsoleDeviceSerialPortConfiguration()
        port.attachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: .standardInput, fileHandleForWriting: .standardOutput)
        c.serialPorts = [port]
        c.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        c.networkDevices = []
        c.directorySharingDevices = []
        c.socketDevices = []
        try c.validate()
        let machine = VZVirtualMachine(configuration: c)
        vm = machine
        machine.delegate = self
        machine.start { result in
            if case .failure = result { Darwin.exit(3) }
        }
        // Independent ceiling even if the Python caller is killed.
        DispatchQueue.main.asyncAfter(deadline: .now() + 300) { Darwin.exit(4) }
    }

    nonisolated func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        Darwin.exit(0)
    }

    nonisolated func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: any Error) {
        Darwin.exit(3)
    }
}

@main
struct Entry {
    @MainActor static func main() {
        guard CommandLine.arguments.count == 2, geteuid() != 0,
              CommandLine.arguments[1].hasPrefix("/") else { Darwin.exit(2) }
        let runner = Runner()
        do {
            try runner.start(root: URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true))
            withExtendedLifetime(runner) { RunLoop.main.run() }
        } catch { Darwin.exit(3) }
    }
}
