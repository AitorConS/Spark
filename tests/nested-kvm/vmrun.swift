import Foundation
import Virtualization

let a = CommandLine.arguments
guard a.count >= 4 else { print("usage: vmrun Image initrd cmdline [cpus] [memMiB]"); exit(2) }
guard VZGenericPlatformConfiguration.isNestedVirtualizationSupported else { print("vmrun: nested virtualization not supported here"); exit(3) }
let cfg = VZVirtualMachineConfiguration()
let boot = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: a[1]))
boot.initialRamdiskURL = URL(fileURLWithPath: a[2])
boot.commandLine = a[3]
cfg.bootLoader = boot
let platform = VZGenericPlatformConfiguration()
platform.isNestedVirtualizationEnabled = true
cfg.platform = platform
cfg.cpuCount = a.count > 4 ? Int(a[4])! : 4
cfg.memorySize = UInt64(a.count > 5 ? Int(a[5])! : 4096) << 20
let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
serial.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading: FileHandle.standardInput, fileHandleForWriting: FileHandle.standardOutput)
cfg.serialPorts = [serial]
cfg.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
try cfg.validate()

final class Delegate: NSObject, VZVirtualMachineDelegate {
    func guestDidStop(_ vm: VZVirtualMachine) { exit(0) }
    func virtualMachine(_ vm: VZVirtualMachine, didStopWithError error: Error) { print("vmrun: stopped: \(error)"); exit(1) }
}
let vm = VZVirtualMachine(configuration: cfg)
let d = Delegate()
vm.delegate = d
vm.start { r in if case .failure(let e) = r { print("vmrun: start failed: \(e)"); exit(1) } }
RunLoop.main.run()
