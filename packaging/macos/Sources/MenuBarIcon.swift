import AppKit
import CoreImage
import SwiftUI

enum WireTireTrayIconState: Equatable {
    /// No route is active as OS-wide System VPN (off, or only local SOCKS5 tunnels active) -> clean monochrome template W ("как сейчас").
    case standard
    /// At least one route is connected as the Primary OS System VPN -> unmistakable Apple-HIG mint pill badge in Menu Bar.
    case systemVPNActive
    /// A Primary OS System VPN route is connecting / retrying / degraded -> amber pill badge in Menu Bar.
    case systemVPNTransitioning
}

enum WireTireGraphics {
    /// Builds the macOS Menu Bar NSStatusItem icon:
    /// - `.standard`: 18x18 monochrome template `NSImage` (`isTemplate = true`) of the WireTire multi-hop `W` + entry/exit dots.
    /// - `.systemVPNActive`: 24x16 rounded mint-emerald capsule (`isTemplate = false`) with dark `#08131C` `W` glyph inside,
    ///   matching macOS's native active system status indicators in the menu bar.
    /// - `.systemVPNTransitioning`: 24x16 rounded amber capsule (`isTemplate = false`) while OS-wide VPN is connecting/retrying.
    static func makeMenuBarIcon(state: WireTireTrayIconState) -> NSImage {
        switch state {
        case .standard:
            let size = NSSize(width: 18, height: 18)
            let img = NSImage(size: size, flipped: true) { _ in
                drawWGlyph(in: NSRect(x: 0, y: 0, width: 18, height: 18), color: .black)
                return true
            }
            img.isTemplate = true
            return img

        case .systemVPNActive, .systemVPNTransitioning:
            let size = NSSize(width: 25, height: 18)
            let img = NSImage(size: size, flipped: true) { _ in
                let pillRect = NSRect(x: 0.5, y: 1.5, width: 24.0, height: 15.0)
                let pillPath = NSBezierPath(roundedRect: pillRect, xRadius: 5.0, yRadius: 5.0)

                if state == .systemVPNActive {
                    // Rich WireTire mint-emerald fill with crisp contrast on both Light and Dark macOS menu bars
                    NSColor(calibratedRed: 0x35 / 255.0, green: 0xD8 / 255.0, blue: 0xA6 / 255.0, alpha: 1.0).setFill()
                } else {
                    NSColor(calibratedRed: 0xF5 / 255.0, green: 0xB9 / 255.0, blue: 0x55 / 255.0, alpha: 1.0).setFill()
                }
                pillPath.fill()

                let glyphColor = NSColor(calibratedRed: 0x07 / 255.0, green: 0x13 / 255.0, blue: 0x1D / 255.0, alpha: 1.0)
                drawWGlyph(in: NSRect(x: 5.0, y: 1.5, width: 15.0, height: 15.0), color: glyphColor)
                return true
            }
            img.isTemplate = false
            return img
        }
    }

    private static func drawWGlyph(in box: NSRect, color: NSColor) {
        let sx = box.width / 24.0
        let sy = box.height / 24.0
        let s = min(sx, sy)
        let ox = box.minX + (box.width - 24.0 * s) * 0.5
        let oy = box.minY + (box.height - 24.0 * s) * 0.5

        func pt(_ x: CGFloat, _ y: CGFloat) -> NSPoint {
            NSPoint(x: ox + x * s, y: oy + y * s)
        }

        color.setStroke()
        color.setFill()

        let path = NSBezierPath()
        path.move(to: pt(3.5, 7.5))
        path.line(to: pt(7.6, 17.5))
        path.line(to: pt(12.0, 10.2))
        path.line(to: pt(16.4, 17.5))
        path.line(to: pt(20.5, 7.5))
        path.lineWidth = 2.3 * s
        path.lineCapStyle = .round
        path.lineJoinStyle = .round
        path.stroke()

        let entryR: CGFloat = 1.95 * s
        let pEntry = pt(3.5, 7.5)
        NSBezierPath(ovalIn: NSRect(x: pEntry.x - entryR, y: pEntry.y - entryR, width: entryR * 2, height: entryR * 2)).fill()

        let exitR: CGFloat = 2.15 * s
        let pExit = pt(20.5, 7.5)
        NSBezierPath(ovalIn: NSRect(x: pExit.x - exitR, y: pExit.y - exitR, width: exitR * 2, height: exitR * 2)).fill()
    }

    /// Generates a razor-sharp native macOS QR code image using Apple CoreImage `CIQRCodeGenerator`.
    static func makeQRCodeImage(from payload: String, dimension: CGFloat = 220) -> NSImage? {
        guard !payload.isEmpty,
              let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(payload.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let ciImg = filter.outputImage else { return nil }

        let extent = ciImg.extent.integral
        guard extent.width > 0, extent.height > 0 else { return nil }
        let scale = max(1, floor(dimension / max(extent.width, extent.height)))
        let scaled = ciImg.transformed(by: CGAffineTransform(scaleX: scale, y: scale))

        let rep = NSCIImageRep(ciImage: scaled)
        let nsImage = NSImage(size: rep.size)
        nsImage.addRepresentation(rep)
        return nsImage
    }
}

/// Pure SwiftUI vector rendering of the canonical Android WireTire App Icon.
struct WireTireAppIconView: View {
    var size: CGFloat = 64

    var body: some View {
        Canvas { ctx, canvasSize in
            let w = canvasSize.width
            let s = w / 80.0
            func mapPt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
                CGPoint(x: (x - 14.0) * s, y: (y - 14.0) * s)
            }

            let tileRect = CGRect(origin: .zero, size: canvasSize)
            let clipPath = Path(roundedRect: tileRect, cornerRadius: 18.0 * s, style: .continuous)
            ctx.clip(to: clipPath)

            // 1. Obsidian-slate linear gradient
            ctx.fill(
                Path(tileRect),
                with: .linearGradient(
                    Gradient(stops: [
                        .init(color: Color(red: 0x08/255, green: 0x0D/255, blue: 0x14/255), location: 0.0),
                        .init(color: Color(red: 0x0E/255, green: 0x17/255, blue: 0x23/255), location: 0.55),
                        .init(color: Color(red: 0x15/255, green: 0x25/255, blue: 0x38/255), location: 1.0),
                    ]),
                    startPoint: mapPt(10, 6),
                    endPoint: mapPt(98, 102)
                )
            )

            // 2. Outer contour ring
            let center = mapPt(54, 54)
            let outerR = 32.0 * s
            ctx.stroke(
                Path(ellipseIn: CGRect(x: center.x - outerR, y: center.y - outerR, width: outerR * 2, height: outerR * 2)),
                with: .color(Color(red: 0x69/255, green: 0xD4/255, blue: 1.0).opacity(0.14)),
                lineWidth: 0.9 * s
            )

            // 3. Tire / tunnel arcs (r = 24)
            let arcR = 24.0 * s
            var bottomArc = Path()
            bottomArc.addArc(center: center, radius: arcR, startAngle: .degrees(-30), endAngle: .degrees(-150), clockwise: false)
            ctx.stroke(
                bottomArc,
                with: .color(Color(red: 0x69/255, green: 0xD4/255, blue: 1.0).opacity(0.28)),
                style: StrokeStyle(lineWidth: 2.2 * s, lineCap: .round)
            )

            var topArc = Path()
            topArc.addArc(center: center, radius: arcR, startAngle: .degrees(-130), endAngle: .degrees(-50), clockwise: false)
            ctx.stroke(
                topArc,
                with: .color(Color(red: 0x69/255, green: 0xD4/255, blue: 1.0).opacity(0.20)),
                style: StrokeStyle(lineWidth: 1.8 * s, lineCap: .round)
            )

            // 4. Multi-hop W route + soft glow
            var wPath = Path()
            wPath.move(to: mapPt(34, 42))
            wPath.addLine(to: mapPt(43, 63))
            wPath.addLine(to: mapPt(54, 46))
            wPath.addLine(to: mapPt(65, 63))
            wPath.addLine(to: mapPt(74, 42))

            ctx.stroke(
                wPath,
                with: .color(Color(red: 0x69/255, green: 0xD4/255, blue: 1.0).opacity(0.16)),
                style: StrokeStyle(lineWidth: 9.2 * s, lineCap: .round, lineJoin: .round)
            )
            ctx.stroke(
                wPath,
                with: .linearGradient(
                    Gradient(stops: [
                        .init(color: Color(red: 0x69/255, green: 0xD4/255, blue: 1.0), location: 0.0),
                        .init(color: Color(red: 0x5C/255, green: 0xE0/255, blue: 0xDC/255), location: 0.55),
                        .init(color: Color(red: 0x60/255, green: 0xE1/255, blue: 0xB8/255), location: 1.0),
                    ]),
                    startPoint: mapPt(33, 43),
                    endPoint: mapPt(75, 41)
                ),
                style: StrokeStyle(lineWidth: 5.2 * s, lineCap: .round, lineJoin: .round)
            )

            // 5. Entry ring, Relay apex, Exit mint beacon
            func fillCircle(_ cx: CGFloat, _ cy: CGFloat, _ r: CGFloat, _ col: Color) {
                let p = mapPt(cx, cy)
                let cr = r * s
                ctx.fill(Path(ellipseIn: CGRect(x: p.x - cr, y: p.y - cr, width: cr * 2, height: cr * 2)), with: .color(col))
            }
            let darkCut = Color(red: 0x0E/255, green: 0x17/255, blue: 0x23/255)
            fillCircle(34, 42, 4.1, Color(red: 0x69/255, green: 0xD4/255, blue: 1.0))
            fillCircle(34, 42, 1.8, darkCut)
            fillCircle(54, 46, 3.4, Color(red: 0x64/255, green: 0xDC/255, blue: 0xDC/255))
            fillCircle(54, 46, 1.4, darkCut)
            fillCircle(74, 42, 6.8, Color(red: 0x60/255, green: 0xE1/255, blue: 0xB8/255).opacity(0.22))
            fillCircle(74, 42, 4.2, Color(red: 0x60/255, green: 0xE1/255, blue: 0xB8/255))
        }
        .frame(width: size, height: size)
        .shadow(color: .black.opacity(0.25), radius: 8, y: 4)
    }
}
