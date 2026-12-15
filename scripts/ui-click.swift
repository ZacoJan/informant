// CI helper: clicks a point in a window, given as an offset from its
// bottom-right corner. UI scripting cannot see the prompt panel, so tests
// click it by position.
import CoreGraphics
import Foundation

let args = CommandLine.arguments
guard args.count == 5, let dx = Double(args[3]), let dy = Double(args[4]) else {
    print("usage: ui-click.swift <owner> <window title> <offset from right> <offset from bottom>")
    exit(2)
}
let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
guard
    let w = windows.first(where: {
        ($0[kCGWindowOwnerName as String] as? String) == args[1]
            && (($0[kCGWindowName as String] as? String) ?? "") == args[2]
    }),
    let b = w[kCGWindowBounds as String] as? [String: Double],
    let x = b["X"], let y = b["Y"], let width = b["Width"], let height = b["Height"]
else {
    print(
        "window not found; on screen: \(windows.compactMap { "\($0[kCGWindowOwnerName as String] ?? "?")/\($0[kCGWindowName as String] ?? "")" })"
    )
    exit(1)
}
let p = CGPoint(x: x + width - dx, y: y + height - dy)
print("clicking \(p) in \(args[1])/\(args[2]) at \(b)")
for type in [CGEventType.leftMouseDown, .leftMouseUp] {
    CGEvent(mouseEventSource: nil, mouseType: type, mouseCursorPosition: p, mouseButton: .left)?.post(
        tap: .cghidEventTap)
    usleep(80_000)
}
