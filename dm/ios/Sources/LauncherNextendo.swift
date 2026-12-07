// The launcher's Online section in an app built with --nextendo (NextendoSignIn.h, dm_nextendo_built): the Nextendo account a game plays online with, whether
// to play online at all, and the birthday a game reads when the account has none. Not rows of settings.tsv: the account is no environment variable, and the
// switch decides DM_NETWORK on top of the LAN play row (NextendoOnline.finish, after the rows are applied). iPhone and iPad only.
import SwiftUI

let nextendoOnlineKey = "nextendo.online"
let nextendoBirthdayKey = "nextendo.birthday"
private let nextendoBirthdayDefault = "2000-01-01"
private let nextendoBirthdayFormat: DateFormatter = {
    let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.calendar = Calendar(identifier: .gregorian)
    f.timeZone = TimeZone(identifier: "UTC"); f.dateFormat = "yyyy-MM-dd"; return f
}()

struct NextendoRows: View {
    let fixed: Bool   // an env file or the launch set DM_NETWORK: the switch is shown, not changed
    @AppStorage(nextendoOnlineKey) private var online = true
    @AppStorage(nextendoBirthdayKey) private var birthday = nextendoBirthdayDefault
    @State private var account: String? = nil
    @State private var note = ""
    @State private var busy = false
    @State private var signedIn = dm_nextendo_signed_in()
    private var birthdayDate: Binding<Date> {
        Binding(get: { nextendoBirthdayFormat.date(from: birthday) ?? nextendoBirthdayFormat.date(from: nextendoBirthdayDefault)! },
                set: { birthday = nextendoBirthdayFormat.string(from: $0) })
    }

    var body: some View {
        HStack(spacing: 12) {
            RowLabel(icon: "globe", changed: !online, changedHelp: "Online play is off") {
                HStack(spacing: 6) {
                    Text("Play online on Nextendo")
                    InfoButton(title: "Nextendo", text: "Online play goes through Nextendo, a community service that stands in for Nintendo's servers. Nextendo asks for a verified e-mail address and a Discord link before online play. Off, the game plays as set below (LAN play or offline).")
                }
            }
            Spacer(minLength: 8)
            Toggle("", isOn: $online).labelsHidden().disabled(fixed)
        }
        HStack(spacing: 12) {
            RowLabel(icon: "person.crop.circle") {
                Text("Nextendo account")
                Text(busy ? "Checking…" : account ?? (signedIn ? "Signed in" : "Not signed in")).font(.footnote).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                if !note.isEmpty { Text(note).font(.footnote).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
            }
            Spacer(minLength: 8)
            if signedIn {
                Button("Sign Out", role: .destructive) { dm_nextendo_sign_out(); signedIn = false; account = nil; note = "" }.disabled(busy)
            } else {
                Button("Sign In…") {
                    busy = true; note = ""
                    dm_nextendo_sign_in { a, e in busy = false; account = a; note = e ?? ""; signedIn = dm_nextendo_signed_in() }
                }.disabled(busy)
            }
        }
        .onAppear {
            guard signedIn else { return }
            busy = true
            dm_nextendo_check { a, e in busy = false; account = a; note = e ?? "" }
        }
        if signedIn {
            HStack(spacing: 12) {
                RowLabel(icon: "birthday.cake") { Text("Birthday, if Nextendo has none") }
                Spacer(minLength: 8)
                DatePicker("", selection: birthdayDate, in: ...Date(), displayedComponents: .date).labelsHidden()
            }
        }
    }
}

enum NextendoOnline {
    /// After the rows are in the environment (model.apply, LanPlay.finish): Nextendo's online mode when the switch is on, and the account info a game reads online
    /// (hle_account.c: the Nextendo account's own birthday and country come first). What an env file or the launch set stays
    static func finish(fixed: Set<String>) {
        guard dm_nextendo_built() else { return }
        let online = UserDefaults.standard.object(forKey: nextendoOnlineKey) as? Bool ?? true
        if online && !fixed.contains("DM_NETWORK") { setenv("DM_NETWORK", "nextendo", 1); fputs("launcher: DM_NETWORK=nextendo (Play online on Nextendo)\n", stderr) }
        if getenv("DM_NEXTENDO_BIRTHDAY") == nil, let b = UserDefaults.standard.string(forKey: nextendoBirthdayKey), nextendoBirthdayFormat.date(from: b) != nil {
            setenv("DM_NEXTENDO_BIRTHDAY", b, 1); fputs("launcher: DM_NEXTENDO_BIRTHDAY set\n", stderr)
        }
        if getenv("DM_NEXTENDO_COUNTRY") == nil, let region = Locale.current.region?.identifier, region.count == 2, region.allSatisfy({ $0.isASCII && $0.isUppercase }) {
            setenv("DM_NEXTENDO_COUNTRY", region, 1); fputs("launcher: DM_NEXTENDO_COUNTRY=\(region)\n", stderr)
        }
    }
}
