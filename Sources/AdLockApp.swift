// SPDX-License-Identifier: GPL-3.0-or-later
// AdLock (com.muzifafa.adlock) — splash-ad cache locking only. No MobileGestalt.
//
// Provenance: feature concepts derived from Erosion-CN's
// AdCacheBlockerView.swift (GPL-3.0, github.com/Kianuni/Erosion-CN) and the
// hotd0g access model of WQFiles (GPL-3.0-or-later); this app is an original
// re-implementation. Deployment target iOS 17.0; no iOS 18+ exclusive APIs.

import SwiftUI

@main
struct AdLockApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}
