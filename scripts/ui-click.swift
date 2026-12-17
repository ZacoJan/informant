// CI helper: clicks a point in a window, given as an offset from its
// bottom-right corner. UI scripting cannot see the prompt panel, so tests
// click it by position. It can also click a point on the screen, or print a
// window's width.
import CoreGraphics
import Foundation

func click(_ p: CGPoint, _ types: [CGEventType], _ button: CGMouseButton) {
    for type in types {
        CGEvent(mouseEventSource: nil, mouseType: type, mouseCursorPosition: p, mouseButton: button)?.post(
            tap: .cghidEventTap)
        usleep(80_000)
    }
}

let args = CommandLine.arguments
if args.count == 4, ["left", "right"].contains(args[1]), let x = Double(args[2]), let y = Double(args[3]) {
    let p = CGPoint(x: x, y: y)
    if args[1] == "left" {
        click(p, [.leftMouseDown, .leftMouseUp], .left)
    } else {
        click(p, [.rightMouseDown, .rightMouseUp], .right)
    }
    exit(0)
}
let widthOnly = args.count == 4 && args[3] == "width"
guard args.count == 5 || widthOnly, let dx = widthOnly ? 0 : Double(args[3]), let dy = widthOnly ? 0 : Double(args[4])
else {
    print(
        "usage: ui-click.swift <owner> <window title> <offset from right> <offset from bottom> | <owner> <window title> width | left|right <x> <y>"
    )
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
if widthOnly {
    print(Int(width))
    exit(0)
}
let p = CGPoint(x: x + width - dx, y: y + height - dy)
print("clicking \(p) in \(args[1])/\(args[2]) at \(b)")
click(p, [.leftMouseDown, .leftMouseUp], .left)
