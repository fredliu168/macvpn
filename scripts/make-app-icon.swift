import AppKit

let size: CGFloat = 1024
let out = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "/tmp/AppIcon-1024.png"

let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil, pixelsWide: Int(size), pixelsHigh: Int(size),
    bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
    colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
rep.size = NSSize(width: size, height: size)

NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)

NSColor.clear.setFill()
NSRect(x: 0, y: 0, width: size, height: size).fill()

// macOS-style rounded square with a safe margin for the system shadow.
let bgRect = NSRect(x: 88, y: 88, width: 848, height: 848)
let bg = NSBezierPath(roundedRect: bgRect, xRadius: 190, yRadius: 190)
let gradient = NSGradient(colors: [
    NSColor(srgbRed: 0.29, green: 0.55, blue: 1.0, alpha: 1),
    NSColor(srgbRed: 0.07, green: 0.22, blue: 0.62, alpha: 1),
    NSColor(srgbRed: 0.03, green: 0.09, blue: 0.29, alpha: 1),
])!
gradient.draw(in: bg, angle: -90)

// Soft light at the top and concentric "tunnel" rings behind the shield.
let glow = NSGradient(colors: [
    NSColor(white: 1, alpha: 0.24), NSColor(white: 1, alpha: 0.0),
])!
glow.draw(fromCenter: NSPoint(x: 512, y: 815), radius: 0,
          toCenter: NSPoint(x: 512, y: 815), radius: 520, options: [])

for (radius, alpha, width): (CGFloat, CGFloat, CGFloat) in [
    (355, 0.10, 16), (292, 0.08, 12), (229, 0.06, 9),
] {
    let ring = NSBezierPath(ovalIn: NSRect(x: 512 - radius, y: 500 - radius,
                                           width: radius * 2, height: radius * 2))
    ring.lineWidth = width
    NSColor(white: 1, alpha: alpha).setStroke()
    ring.stroke()
}

// A faint inner highlight around the tile edge.
let edge = NSBezierPath(roundedRect: bgRect.insetBy(dx: 6, dy: 6),
                        xRadius: 184, yRadius: 184)
edge.lineWidth = 12
NSColor(white: 1, alpha: 0.10).setStroke()
edge.stroke()

// White shield + padlock symbol (SF Symbols).
if let base = NSImage(systemSymbolName: "lock.shield.fill", accessibilityDescription: nil) {
    let config = NSImage.SymbolConfiguration(pointSize: 520, weight: .semibold)
        .applying(NSImage.SymbolConfiguration(hierarchicalColor: .white))
    if let symbol = base.withSymbolConfiguration(config) {
        let h: CGFloat = 505
        let w = h * symbol.size.width / max(symbol.size.height, 1)
        let dst = NSRect(x: (size - w) / 2, y: (size - h) / 2 + 30, width: w, height: h)
        symbol.draw(in: dst, from: .zero, operation: .sourceOver, fraction: 1.0)
    }
} else {
    NSLog("SF Symbol lock.shield.fill unavailable")
}

NSGraphicsContext.restoreGraphicsState()

let data = rep.representation(using: .png, properties: [:])!
try data.write(to: URL(fileURLWithPath: out))
print("wrote \(out) (\(data.count) bytes)")
