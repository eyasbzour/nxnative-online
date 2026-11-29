// Launcher: the settings screen shown before the game starts (front_ios.m dm_show_launcher). Its settings come from the app's dm/launcher.json (an app of several programs: dm/p<N>/launcher.json), which build_ipa.sh writes for this game
// from dm/games/settings.tsv (dm/games/settings.py): each sets an environment variable the host reads when the game starts. A variable an env file set (Documents/env.txt, the bundle's
// dm/env.txt; main.m lists them in DM_ENV_FILE_KEYS) is shown but kept. All settings share one screen, grouped by section (rows: LauncherRow.swift). Choices that differ from the game's default are kept
// in UserDefaults; Reset to tested defaults shows the defaults, and Play then forgets them. DM_LAUNCHER=0 in Documents/env.txt starts the game at once with the saved choices; DM_SAVED_CHOICES=0 ignores them (and keeps them)
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import os

private func info(_ key: String) -> Any? { Bundle.main.object(forInfoDictionaryKey: key) }


/// Cloud saves: an iCloud Drive folder shared with the Mac app (chosen in its settings window's
/// Cloud saves too). The host brings the save in from there when the game starts and
/// sends it there after each save (dm/host/save_sync.h); the folder is a bookmark (CloudSaves.m).
private struct CloudSavesSection: View {
    let checking: Bool
    let folder: String
    let note: String
    let choose: () -> Void
    let clear: () -> Void

    var body: some View {
        Section {
            HStack {
                Text("Cloud saves")
                Spacer()
                Text(folder.isEmpty ? "Off" : (folder as NSString).lastPathComponent)
                    .foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            Button(folder.isEmpty ? "Choose a folder in iCloud Drive…" : "Choose a different folder…", action: choose)
                .disabled(checking)
            if !folder.isEmpty {
                Button("Turn off cloud saves", role: .destructive, action: clear)
                    .disabled(checking)
            }
        } footer: {
            Text(note.isEmpty
                 ? "Choose a folder in iCloud Drive, and the same one in the Mac app's Cloud saves. The save comes in when the game starts and goes out after each save; a save that is replaced is kept in save-backups."
                 : note)
        }
    }
}

/// The birthday a game reads from the Nintendo Account info in Nextendo mode (hle_account.c, DM_NEXTENDO_BIRTHDAY), when the Nextendo account gives none (the host
/// takes the account's first); iOS does not give apps the owner's. Kept under its own key as YYYY-MM-DD; 2000-01-01 (what Ryujinx-Nextendo and Mush8 send) until the player picks one
private let nextendoBirthdayKey = "nextendo.birthday"
private let nextendoBirthdayDefault = "2000-01-01"
private let nextendoBirthdayFormat: DateFormatter = {
    let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.calendar = Calendar(identifier: .gregorian)
    f.timeZone = TimeZone(identifier: "UTC"); f.dateFormat = "yyyy-MM-dd"; return f
}()

/// Nextendo: the account a game in Nextendo mode plays online with (NextendoSignIn.m). Only in an app built with --nextendo.
private struct NextendoSection: View {
    @State private var account: String? = nil
    @State private var note = ""
    @State private var busy = false
    @AppStorage(nextendoBirthdayKey) private var birthday = nextendoBirthdayDefault
    private var birthdayDate: Binding<Date> {
        Binding(get: { nextendoBirthdayFormat.date(from: birthday) ?? nextendoBirthdayFormat.date(from: nextendoBirthdayDefault)! },
                set: { birthday = nextendoBirthdayFormat.string(from: $0) })
    }

    var body: some View {
        Section {
            HStack {
                Text("Nextendo account")
                Spacer()
                Text(busy ? "Checking…" : account ?? "Not signed in").foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            if dm_nextendo_signed_in() {
                DatePicker("Birthday, if Nextendo has none", selection: birthdayDate, in: ...Date(), displayedComponents: .date)
                Button("Sign out", role: .destructive) { dm_nextendo_sign_out(); account = nil; note = "" }.disabled(busy)
            } else {
                Button("Sign in…") {
                    busy = true; note = ""
                    dm_nextendo_sign_in { a, e in busy = false; account = a; note = e ?? "" }
                }.disabled(busy)
            }
        } header: { Text("Online") } footer: {
            Text(note.isEmpty ? "Online play goes through Nextendo, a community service. Set Network to Nextendo to use it. Nextendo asks for a verified e-mail address and a Discord link before online play." : note)
        }
        .onAppear {
            guard dm_nextendo_signed_in() else { return }
            busy = true
            dm_nextendo_check { a, e in busy = false; account = a; note = e ?? "" }
        }
    }
}

/// The name other players see (DM_NICK; hle_account.c GetNickname). Empty: the Nextendo username in Nextendo mode, else Player. At most 10 characters, a Switch
/// nickname's limit, which game menus are sized for. Kept under its own key, as VPN play's choices are, and put in the environment at Play while Network is not offline
private let playerNameKey = "player.name"
private let playerNameMax = 10
private struct PlayerNameSection: View {
    @Binding var name: String
    let fixed: Bool   // an env file or the launch set DM_NICK: shown, not changed

    var body: some View {
        Section {
            TextField("Use my Nextendo name", text: $name)
                .textInputAutocapitalization(.never).autocorrectionDisabled().disabled(fixed)
                .onChange(of: name) { _, typed in if typed.count > playerNameMax { name = String(typed.prefix(playerNameMax)) } }
        } header: { Text("Player name") } footer: {
            Text(fixed ? "Set by an env file or at launch." : "The name other players see, up to 10 characters. Leave it empty to use your Nextendo username (Player when not signed in).")
        }
    }
}

/// VPN play (DM_NET_VPN and DM_NET_DISCOVERY_PEER; docs/reference/services.md, Local play over a VPN): LAN and Local wireless with friends on other networks, through
/// a VPN app every player is on. Not rows of the settings list, since an address is none of its kinds (docs/frontends.md): the choices are kept under keys of their own
/// (vpnPlay.on, vpnPlay.host) and LauncherView puts them in the environment at Play: a typed host's address by itself, else the switch. Shown while Network is LAN, Local wireless or Automatic.
private func vpnAddressValid(_ s: String) -> Bool { var a = in_addr(); return inet_pton(AF_INET, s, &a) == 1 }
private struct VpnSection: View {
    @Binding var on: Bool
    @Binding var host: String
    let fixed: Bool   // an env file or the launch set one of the two: shown, not changed

    private var footer: String {
        if fixed { return "Set by an env file or at launch." }
        let h = host.trimmingCharacters(in: .whitespaces)
        if !h.isEmpty && !vpnAddressValid(h) { return "That isn't an IPv4 address. It looks like 100.101.2.3." }
        if !h.isEmpty { return "You'll join the host at this address through your VPN app." }
        return "For friends on other networks, all on the same Tailscale, ZeroTier or NetBird network. To join on Tailscale or NetBird, type the host's address from the VPN app (100.x.x.x). To host, or to join on ZeroTier, turn on Play over a VPN."
    }

    var body: some View {
        Section {
            // An address alone is VPN play for a joiner; the switch is for the host and ZeroTier, who type none (LauncherView.applyVpn)
            TextField("Host's VPN address", text: $host)
                .keyboardType(.numbersAndPunctuation).textInputAutocapitalization(.never).autocorrectionDisabled()
            if host.trimmingCharacters(in: .whitespaces).isEmpty { Toggle("Play over a VPN", isOn: $on) }
        } header: { Text("VPN play") } footer: { Text(footer) }
        .disabled(fixed)
    }
}

private struct LauncherView: View {
    @ObservedObject var m: LauncherModel
    let play: () -> Void
    @State private var memory = os_proc_available_memory()
    @State private var checking = false
    @State private var check = 0   // which Play the running check is for: one the player went on from without it is dropped
    @State private var report: SaveSyncReport?
    @State private var asking: SaveSyncReport.Step?
    @AppStorage("vpnPlay.on") private var vpnOn = false
    @AppStorage("vpnPlay.host") private var vpnHost = ""

    @AppStorage(padMapKey) private var padMap = ""
    private var padMapFixed: Bool { m.fixed.contains("DM_PAD_MAP") }
    @AppStorage(playerNameKey) private var playerName = ""
    private var nameFixed: Bool { m.fixed.contains("DM_NICK") }
    private var nameShown: Bool { ["lan", "ldn", "nextendo", "auto"].contains(m.values["DM_NETWORK"] ?? "") }
    private var vpnFixed: Bool { m.fixed.contains("DM_NET_VPN") || m.fixed.contains("DM_NET_DISCOVERY_PEER") }
    private var vpnShown: Bool { ["lan", "ldn", "auto"].contains(m.values["DM_NETWORK"] ?? "") }
    private var vpnTyped: String { vpnHost.trimmingCharacters(in: .whitespaces) }
    // A typo in the host's address would leave joiners searching nobody: Play waits for an address or an empty field
    private var vpnBlocks: Bool { vpnShown && !vpnFixed && !vpnTyped.isEmpty && !vpnAddressValid(vpnTyped) }
    @State private var pickingCloudFolder = false
    @State private var cloudFolder = ""
    @State private var cloudNote = ""

    var body: some View {
        GeometryReader { geometry in
            // Landscape: the game's name and Play on the left third, the settings beside them; upright (Rotation, an iPad turned), the name and Play above the settings
            if geometry.size.width >= geometry.size.height {
                HStack(spacing: 0) {
                    header(icon: 96)
                        .padding(16)
                        .frame(width: geometry.size.width / 3, height: geometry.size.height)
                    settingsList.frame(width: geometry.size.width * 2 / 3)
                }
            } else {
                VStack(spacing: 0) {
                    header(icon: 64).padding(.horizontal, 16).padding(.vertical, 12)
                    settingsList
                }
            }
        }
        .preferredColorScheme(.dark)
        // Native fileImporter above the landscape/portrait split: presents UIDocumentPickerViewController directly (not embedded as a child of a SwiftUI sheet host), avoids per-row Section modifiers (LNPANDY/NX2Apple#315), and keeps picker identity across orientation changes (seedds/nxnative#3278).
        .fileImporter(isPresented: $pickingCloudFolder, allowedContentTypes: [.folder]) { result in
            switch result {
            case .success(let url):
                if dm_store_cloud_saves(url) {
                    cloudNote = "Saved. The game uses this folder when you press Play."
                    refreshCloudSaves()
                } else {
                    cloudNote = "That folder could not be remembered — try a different one."
                }
            case .failure(let error):
                let ns = error as NSError
                if error is CancellationError || (ns.domain == NSCocoaErrorDomain && ns.code == NSUserCancelledError) { return }
                fputs("launcher: cloud-save folder picker failed: \(error.localizedDescription)\n", stderr)
                cloudNote = "That folder could not be opened — try a different one."
            }
        }
        .confirmationDialog(SaveSyncReport.chooseTitle, isPresented: isAsking(.choose), titleVisibility: .visible, presenting: report) { r in
            Button(r.localLabel(here: "iPhone")) { go(r.localChoice) }
            Button(r.cloudLabel) { go(r.cloudChoice) }
            Button("Cancel", role: .cancel) {}
        } message: { r in Text(r.chooseMessage(here: "iPhone")) }
        .confirmationDialog(SaveSyncReport.unreadableTitle, isPresented: isAsking(.unreadable), titleVisibility: .visible, presenting: report) { r in
            Button("Play This iPhone's Save") { go("offline") }   // the mount does not wait for the cloud again
            Button("Try Again") { DispatchQueue.main.async { start() } }
            Button("Cancel", role: .cancel) {}
        } message: { r in Text(r.unreadableMessage(here: "iPhone")) }
        .confirmationDialog(SaveSyncReport.missingTitle, isPresented: isAsking(.missing), titleVisibility: .visible, presenting: report) { r in
            Button("Try Again") { DispatchQueue.main.async { start() } }
            Button("Play Without Sending") { go("offline") }   // this iPhone's save, not sent: the next start compares again
            Button(r.sendLabel(here: "iPhone"), role: .destructive) { go(r.localChoice) }   // local:none
            Button("Cancel", role: .cancel) {}
        } message: { r in Text(r.missingMessage(here: "iPhone")) }
        .task {
            while !Task.isCancelled {
                memory = os_proc_available_memory()
                try? await Task.sleep(for: .seconds(2))
            }
        }
        // Rotation turns the screen as soon as it is picked, before Play (front_ios.m dm_rotation_set); the saved pick at once when the screen shows
        .onAppear {
            refreshCloudSaves()
            if let v = m.values["DM_ROTATION"] { dm_rotation_set(v) }
        }
        .onChange(of: m.values["DM_ROTATION"]) { _, v in if let v { dm_rotation_set(v) } }
    }

    private func refreshCloudSaves() {
        var stale: ObjCBool = false
        cloudFolder = dm_cloud_saves_path(&stale) ?? ""
        if stale.boolValue && cloudFolder.isEmpty {
            cloudNote = "The folder you chose before is no longer readable. Please choose it again."
        }
    }

    private func header(icon size: CGFloat) -> some View {
        VStack(spacing: size > 64 ? 16 : 8) {
            if let icon = appIcon() {
                Image(uiImage: icon).resizable().frame(width: size, height: size)
                    .clipShape(RoundedRectangle(cornerRadius: size * 22 / 96))
                    .accessibilityHidden(true)
            }
            Text((info("CFBundleDisplayName") as? String) ?? "Game")
                .font(.title.weight(.bold)).multilineTextAlignment(.center)
            Text("Version \((info("CFBundleShortVersionString") as? String) ?? "")")
                .font(.callout).foregroundStyle(.secondary)
            playButton
        }
    }

    private var settingsList: some View {
        List {
            ForEach(m.sections, id: \.self) { section in
                let rows = m.rows(in: section)
                if !rows.isEmpty {
                    Section(section) {
                        ForEach(rows) { SettingRow(s: $0, m: m) }
                    }
                }
            }
            ButtonMappingSection(fixed: padMapFixed)
            if vpnShown {
                VpnSection(on: vpnFixed ? .constant(getenv("DM_NET_VPN").map { String(cString: $0) == "1" } ?? false) : $vpnOn,
                           host: vpnFixed ? .constant(getenv("DM_NET_DISCOVERY_PEER").map { String(cString: $0) } ?? "") : $vpnHost, fixed: vpnFixed)
            }
            if nameShown {
                PlayerNameSection(name: nameFixed ? .constant(getenv("DM_NICK").map { String(cString: $0) } ?? "") : $playerName, fixed: nameFixed)
            }
            Section {
                Button("Reset to tested defaults") { m.reset() }
                    .disabled(!m.changed)
            } footer: {
                Text("Brings back all settings this game was tested with.")
            }
            if dm_nextendo_built() { NextendoSection() }
            // The background save check reads the selected folder until it returns.
            CloudSavesSection(
                checking: checking,
                folder: cloudFolder,
                note: cloudNote,
                choose: { pickingCloudFolder = true },
                clear: { dm_clear_cloud_saves(); refreshCloudSaves(); cloudNote = "" }
            )
            if PrewarmManifestUpdate.available || PrewarmUpload.available {
                Section {
                    if PrewarmManifestUpdate.available { PrewarmManifestSetting() }
                    if PrewarmUpload.available { PrewarmUploadSetting() }
                }
            }
            Section {
                HStack {
                    Text("Memory available")
                    Spacer()
                    Text(ByteCountFormatter.string(fromByteCount: Int64(memory), countStyle: .memory)).monospacedDigit().foregroundStyle(.secondary)
                }
            }
        }
        .listStyle(.insetGrouped)
        .contentMargins(.horizontal, 12, for: .scrollContent)
    }

    @ViewBuilder var playButton: some View {
        let button = Button(action: start) { Text("Play").font(.title3.weight(.semibold)).frame(maxWidth: 220) }.controlSize(.large).disabled(checking || vpnBlocks)
        if #available(iOS 26.0, *) { button.buttonStyle(.glassProminent) } else { button.buttonStyle(.borderedProminent) }
        if checking {
            VStack(spacing: 6) {
                HStack(spacing: 6) { ProgressView(); Text("Checking the cloud save…").font(.callout).foregroundStyle(.secondary) }
                Button("Play Without It") { check += 1; go("offline") }.font(.callout)
            }
        }
    }

    private func isAsking(_ step: SaveSyncReport.Step) -> Binding<Bool> {
        Binding(get: { asking == step }, set: { if !$0 && asking == step { asking = nil } })
    }

    /// Play, once the cloud's save is compared with this iPhone's (save_sync_report, SaveSyncReport): a save that changed on both sides is the player's pick, not the
    /// newer file's, and a cloud save that did not come is said so before the game starts without it.
    private func start() {
        dm_cloud_saves_env()   // DM_SAVE_SYNC from the picked folder, as the game's mount will read it (front_ios.m calls it again at the start)
        let folder = getenv("DM_SAVE_SYNC").map { String(cString: $0) }
        guard let folder, SaveSyncReport.syncEnabled(folder) else { go(nil); return }
        check += 1; checking = true; asking = nil
        let mine = check
        DispatchQueue.global(qos: .userInitiated).async {
            let r = Self.compare(folder: folder)
            DispatchQueue.main.async {
                guard checking, check == mine else { return }   // the player played without it
                checking = false
                switch SaveSyncReport.step(r) {
                case .play(let choice): go(choice)
                case let step: report = r; asking = step
                }
            }
        }
    }

    /// Blocks while the cloud's file downloads (SaveSyncReport.waitMs at most). nil: no report (the host then decides as it always did)
    private static func compare(folder: String) -> SaveSyncReport? {
        // getenv, not ProcessInfo.environment: main.m sets DM_SAVE and applies env.txt after that snapshot
        guard let save = getenv("DM_SAVE") else { fputs("launcher: save sync: no DM_SAVE\n", stderr); return nil }
        var buf = [CChar](repeating: 0, count: 1024)
        let r = folder.withCString { save_sync_report(save, dm_save_title(), $0, SaveSyncReport.waitMs, &buf, buf.count) }
        guard r == 0 else {
            fputs("launcher: save sync: no report on \(String(cString: save))\n", stderr)
            return nil
        }
        let line = String(cString: buf)
        fputs("launcher: save sync: \(line)\n", stderr)
        return SaveSyncReport(line: line)
    }

    private func go(_ choice: String?) {
        asking = nil
        if let choice { setenv("DM_SAVE_SYNC_CHOICE", choice, 1); fputs("launcher: DM_SAVE_SYNC_CHOICE=\(choice)\n", stderr) }
        applyVpn()
        applyNextendoProfile()
        applyPlayerName()
        applyPadMap()
        play()
    }

    /// Button mapping (ButtonMappingSection, LauncherRow.swift): the buttons the player changed, for DmGamepad.m's controllers; what an env file or the launch set stays,
    /// and DM_SAVED_CHOICES=0 leaves the saved choices out as for the rows
    private func applyPadMap() {
        let map = padMapText(padMapParse(padMap))
        guard !padMapFixed, !m.ignoreSaved, !map.isEmpty else { return }
        setenv("DM_PAD_MAP", map, 1); fputs("launcher: DM_PAD_MAP=\(map)\n", stderr)
    }

    /// The typed player name (PlayerNameSection), while Network is not offline; what an env file or the launch set stays, and an empty field leaves the game's default
    private func applyPlayerName() {
        let typed = playerName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !nameFixed, nameShown, !typed.isEmpty else { return }
        setenv("DM_NICK", String(typed.prefix(playerNameMax)), 1); fputs("launcher: DM_NICK set\n", stderr)
    }

    /// The birthday picked under the Nextendo account and the device's region, for the Nintendo Account info a game reads online (hle_account.c: the Nextendo
    /// account's own country comes first). What an env file or the launch set stays
    private func applyNextendoProfile() {
        guard dm_nextendo_built() else { return }
        if getenv("DM_NEXTENDO_BIRTHDAY") == nil, let b = UserDefaults.standard.string(forKey: nextendoBirthdayKey), nextendoBirthdayFormat.date(from: b) != nil {
            setenv("DM_NEXTENDO_BIRTHDAY", b, 1); fputs("launcher: DM_NEXTENDO_BIRTHDAY set\n", stderr)
        }
        if getenv("DM_NEXTENDO_COUNTRY") == nil, let region = Locale.current.region?.identifier, region.count == 2, region.allSatisfy({ $0.isASCII && $0.isUppercase }) {
            setenv("DM_NEXTENDO_COUNTRY", region, 1); fputs("launcher: DM_NEXTENDO_COUNTRY=\(region)\n", stderr)
        }
    }

    /// VPN play's two variables, while Network is LAN, Local wireless or Automatic (VpnSection); what an env file or the launch set stays
    private func applyVpn() {
        if vpnFixed { fputs("launcher: VPN play kept as the env file or launch set it\n", stderr); return }
        // A typed host's address is VPN play by itself (a joiner); with none, the switch (the host, or a joiner on ZeroTier, whose network is searched)
        guard vpnShown && (vpnOn || !vpnTyped.isEmpty) else { return }
        setenv("DM_NET_VPN", "1", 1)
        if vpnTyped.isEmpty { fputs("launcher: DM_NET_VPN=1\n", stderr); return }
        setenv("DM_NET_DISCOVERY_PEER", vpnTyped, 1); fputs("launcher: DM_NET_VPN=1 DM_NET_DISCOVERY_PEER=\(vpnTyped)\n", stderr)
    }

    private func appIcon() -> UIImage? {
        if let i = UIImage(named: "AppIcon") { return i }
        guard let icons = info("CFBundleIcons") as? [String: Any], let primary = icons["CFBundlePrimaryIcon"] as? [String: Any],
              let files = primary["CFBundleIconFiles"] as? [String], let last = files.last else { return nil }
        return UIImage(named: last)
    }
}

// Shows the launcher over the root view controller and calls done once the settings are in the environment; false (done is not called) when there is no launcher
@_cdecl("dm_show_launcher")
public func dmShowLauncher(_ viewController: UnsafeMutableRawPointer, _ done: @convention(c) () -> Void) -> Bool {
    // a game of several programs (main.m): the running program's settings, in its dm/p<N>
    let dir = getenv("DM_APP_DM").map { URL(fileURLWithPath: String(cString: $0)) } ?? Bundle.main.resourceURL?.appendingPathComponent("dm")
    guard let url = dir?.appendingPathComponent("launcher.json"), let data = try? Data(contentsOf: url) else { return false }
    guard let file = try? JSONDecoder().decode(SettingsFile.self, from: data), !file.settings.isEmpty else { fputs("[RED] launcher: dm/launcher.json cannot be read; starting the game\n", stderr); return false }
    let model = LauncherModel(file.settings)
    gameMenuModel = model   // the in-game menu shows and saves the same choices (GameMenu.swift)
    if ProcessInfo.processInfo.environment["DM_LAUNCHER"] == "0" { fputs("launcher: off (DM_LAUNCHER=0)\n", stderr); model.apply(persist: false); return false }
    let parent = Unmanaged<UIViewController>.fromOpaque(viewController).takeUnretainedValue()
    var host: UIViewController?
    let view = LauncherView(m: model) {
        guard let h = host else { return }
        host = nil
        model.apply()
        h.dismiss(animated: false) { done() }
    }
    let h = DmHostingController(rootView: view)
    h.modalPresentationStyle = .fullScreen
    host = h
    parent.present(h, animated: false)
    fputs("launcher: \(file.settings.count) settings shown\n", stderr)
    return true
}
