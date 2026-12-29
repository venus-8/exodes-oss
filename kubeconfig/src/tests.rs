//! Every name, address, key and token here is made up.

use super::*;

const LIMIT: usize = 64 * 1024;
const CA: &str = "-----BEGIN CERTIFICATE-----\nbWFkZSB1cCBhdXRob3JpdHk=\n-----END CERTIFICATE-----\n";
const CERT: &str = "-----BEGIN CERTIFICATE-----\nbWFkZSB1cCBjbGllbnQ=\n-----END CERTIFICATE-----\n";
const KEY: &str = "-----BEGIN PRIVATE KEY-----\nbWFkZSB1cCBrZXk=\n-----END PRIVATE KEY-----\n";

fn b64(data: &str) -> String {
    let mut out = Vec::new();
    base64::encode(data.as_bytes(), &mut |byte| out.push(byte));
    String::from_utf8(out).unwrap()
}

/// Fills the names in braces with the base64 of the PEM blocks above.
fn fill_in(template: &str) -> String {
    template.replace("{CA}", &b64(CA)).replace("{CERT}", &b64(CERT)).replace("{KEY}", &b64(KEY))
}

/// `kubectl config view --raw --flatten`.
const KUBECTL: &str = "\
apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: {CA}
    server: https://[2001:db8::1]:6443
  name: example
contexts:
- context:
    cluster: example
    namespace: example-ns
    user: example-admin
  name: example-admin@example
current-context: example-admin@example
kind: Config
preferences: {}
users:
- name: example-admin
  user:
    client-certificate-data: {CERT}
    client-key-data: {KEY}
";

/// admin.conf as kubeadm writes it.
const KUBEADM: &str = "\
apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: {CA}
    server: https://k8s.example.com:6443
  name: kubernetes
contexts:
- context:
    cluster: kubernetes
    user: kubernetes-admin
  name: kubernetes-admin@kubernetes
current-context: kubernetes-admin@kubernetes
kind: Config
users:
- name: kubernetes-admin
  user:
    client-certificate-data: {CERT}
    client-key-data: {KEY}
";

const JSON: &str = r#"{
    "kind": "Config",
    "apiVersion": "v1",
    "preferences": {},
    "clusters": [{"name": "example", "cluster": {
        "server": "https://k8s.example.com/k8s/clusters/c-1",
        "certificate-authority-data": "{CA}",
        "insecure-skip-tls-verify": false,
        "extensions": [{"name": "info", "extension": {"a": [1, 2, {"b": null}]}}]
    }}],
    "users": [{"name": "example-admin", "user": {"token": "made.up.token"}}],
    "contexts": [{"name": "example", "context": {"cluster": "example", "user": "example-admin"}}],
    "current-context": "example"
}"#;

const SMALL: &str = "\
clusters:
- name: c
  cluster: {server: \"https://k8s.example.com\", certificate-authority-data: '{CA}'}
contexts:
- name: x
  context:
    cluster: c
    user: u
users:
- name: u
  user:
    token: made.up.token
";

fn accept(text: &str) -> Master {
    match read(text, LIMIT) {
        Ok(master) => master,
        Err(error) => panic!("refused: {error}\n{text}"),
    }
}

fn refusal(text: &str) -> Refusal {
    match read(text, LIMIT) {
        Ok(_) => panic!("accepted:\n{text}"),
        Err(error) => error.refusal,
    }
}

fn token(master: &Master) -> &[u8] {
    match &master.credential {
        Credential::Token(token) => token.as_bytes(),
        Credential::ClientCertificate { .. } => panic!("not a token"),
    }
}

/// Server, CA and both halves of the credential, for comparing.
fn parts(master: &Master) -> (String, Vec<u8>, Vec<u8>, Vec<u8>) {
    let (certificate, secret) = match &master.credential {
        Credential::Token(token) => (Vec::new(), token.as_bytes()),
        Credential::ClientCertificate { certificate_pem, key_pem } => (certificate_pem.clone(), key_pem.as_bytes()),
    };
    (master.server.clone(), master.ca_pem.clone(), certificate, secret.to_vec())
}

fn assert_certificate(text: &str, server: &str) {
    let master = accept(text);
    assert_eq!(parts(&master), (server.to_string(), CA.into(), CERT.into(), KEY.into()));
}

#[test]
fn reads_the_files_of_kubectl_and_kubeadm() {
    assert_certificate(&fill_in(KUBECTL), "https://[2001:db8::1]:6443");
    assert_certificate(&fill_in(KUBEADM), "https://k8s.example.com:6443");
    assert_certificate(&fill_in(KUBEADM).replace('\n', "\r\n"), "https://k8s.example.com:6443");
    let started = format!("\u{feff}# written by hand\n--- # start\n\n{}\n# end\n", fill_in(KUBEADM));
    assert_certificate(&started, "https://k8s.example.com:6443");
}

#[test]
fn reads_a_file_without_its_last_line_break() {
    // What `$(kubectl config view --raw --flatten)` gives.
    let certificate = fill_in(KUBECTL);
    assert_certificate(certificate.trim_end(), "https://[2001:db8::1]:6443");
    let user = certificate.find("    client-certificate-data").unwrap();
    let master = accept(&format!("{}    token: made.up.token", &certificate[..user]));
    assert_eq!(token(&master), b"made.up.token");
    assert_eq!(master.server, "https://[2001:db8::1]:6443");
}

#[test]
fn reads_json() {
    let master = accept(&fill_in(JSON));
    assert_eq!(master.server, "https://k8s.example.com/k8s/clusters/c-1");
    assert_eq!(token(&master), b"made.up.token");
    assert_eq!(master.ca_pem, CA.as_bytes());
    // Indented with tabs, and on one line without spaces.
    accept(&fill_in(JSON).replace("    ", "\t"));
    let compact: String = fill_in(JSON).split('\n').map(str::trim).collect();
    accept(&compact.replace(": ", ":").replace(", ", ","));
}

#[test]
fn reads_quoted_and_block_values() {
    assert_eq!(token(&accept(&fill_in(SMALL))), b"made.up.token");
    for written in [
        "'made.up.token'",
        "\"made.up.token\"",
        "\"made\\u002eup\\x2etoken\"",
        "made.up.token   # a comment",
        "|-\n      made.up.token\n",
    ] {
        let text = fill_in(SMALL).replace("made.up.token", written);
        assert_eq!(token(&accept(&text)), b"made.up.token", "{written}");
    }
    let text = fill_in(SMALL).replace("made.up.token", "'it''s#not:a-comment'");
    assert_eq!(token(&accept(&text)), b"it's#not:a-comment");
    // Base64 broken into lines by a block.
    let ca = b64(CA);
    let (head, tail) = ca.split_at(20);
    let block = format!("cluster:\n    server: https://k8s.example.com\n    certificate-authority-data: |\n      {head}\n\n      {tail}\n");
    let text = fill_in(SMALL).replace(&format!("cluster: {{server: \"https://k8s.example.com\", certificate-authority-data: '{ca}'}}\n"), &block);
    assert_eq!(accept(&text).ca_pem, CA.as_bytes());
}

#[test]
fn every_rule_refuses() {
    const SERVER: &str = "server: \"https://k8s.example.com\"";
    const TOKEN: &str = "    token: made.up.token\n";
    let small = fill_in(SMALL);
    let user = |line: &str| (TOKEN.to_string(), format!("{TOKEN}    {line}\n"));
    let cluster = |entry: &str| (SERVER.to_string(), format!("{SERVER}, {entry}"));
    let server = |url: &str| (SERVER.to_string(), format!("server: \"{url}\""));
    let change = |from: &str, to: &str| (from.to_string(), to.to_string());
    let certificate = format!("    client-certificate-data: {}\n    client-key-data: {}\n", b64(CERT), b64(KEY));

    let cases: Vec<((String, String), Refusal)> = vec![
        (change("contexts:\n", "contexts:\n- name: y\n  context: {cluster: c, user: u}\n"), Refusal::ContextCount),
        (change("clusters:\n", "clusters:\n- name: d\n  cluster: {}\n"), Refusal::ClusterCount),
        (change("users:\n", "users:\n- name: v\n  user: {}\n"), Refusal::UserCount),
        (change("    cluster: c\n", "    cluster: d\n"), Refusal::MissingCluster),
        (change("    user: u\n", "    user: v\n"), Refusal::MissingUser),
        (change("users:\n", "current-context: y\nusers:\n"), Refusal::CurrentContext),
        (change("users:\n", "kind: Secret\nusers:\n"), Refusal::NotKubeconfig),
        (change("users:\n", "apiVersion: v2\nusers:\n"), Refusal::NotKubeconfig),
        (server("http://k8s.example.com"), Refusal::Server),
        (server("https://"), Refusal::Server),
        (server("https://:6443"), Refusal::Server),
        (server("https://a@k8s.example.com"), Refusal::Server),
        (server("https://k8s.example.com?a=1"), Refusal::Server),
        (server("https://k8s.example.com#a"), Refusal::Server),
        (server("https://k8s.example.com:0"), Refusal::Server),
        (server("https://k8s.example.com:65536"), Refusal::Server),
        (server("https://k8s.example.com:+1"), Refusal::Server),
        (server("https://2001:db8::1"), Refusal::Server),
        (server("https://[2001:db8::g]"), Refusal::Server),
        (server("https://[2001:db8::1]x"), Refusal::Server),
        (server("https://k8s.example.com\\\\@example.org"), Refusal::Server),
        (server("https://k8s.%65xample.com"), Refusal::Server),
        (server("https://k8s example.com"), Refusal::Server),
        (change("certificate-authority-data: ", "certificate-authority-data: '', extensions: "), Refusal::MissingCa),
        (cluster("certificate-authority: /made/up/ca.crt"), Refusal::FilePath),
        (user("client-certificate: /made/up/a.crt"), Refusal::FilePath),
        (user("client-key: /made/up/a.key"), Refusal::FilePath),
        (user("tokenFile: /made/up/token"), Refusal::FilePath),
        (user("exec: {command: made-up}"), Refusal::Exec),
        (user("auth-provider: {name: oidc}"), Refusal::AuthProvider),
        (user("username: admin"), Refusal::BasicAuth),
        (user("password: made-up"), Refusal::BasicAuth),
        (cluster("insecure-skip-tls-verify: true"), Refusal::InsecureSkipTlsVerify),
        (cluster("insecure-skip-tls-verify: \"yes\""), Refusal::InsecureSkipTlsVerify),
        (cluster("proxy-url: \"socks5://proxy.example.com\""), Refusal::ProxyUrl),
        (cluster("tls-server-name: other.example.com"), Refusal::TlsServerName),
        (user("as: admin"), Refusal::Impersonation),
        (user("as-groups: [admins]"), Refusal::Impersonation),
        (user("as-uid: '1'"), Refusal::Impersonation),
        (user("as-user-extra: {}"), Refusal::Impersonation),
        (cluster("disable-compression: true"), Refusal::UnknownKey),
        (user("surprise: 1"), Refusal::UnknownKey),
        (change("    user: u\n", "    user: u\n    surprise: 1\n"), Refusal::UnknownKey),
        (change("- name: u\n", "- name: u\n  surprise: 1\n"), Refusal::UnknownKey),
        (change("users:\n", "surprise: 1\nusers:\n"), Refusal::UnknownKey),
        (change(TOKEN, "    token: ''\n"), Refusal::NoCredential),
        (change(TOKEN, "    extensions: []\n"), Refusal::NoCredential),
        (change(TOKEN, &format!("{TOKEN}{certificate}")), Refusal::TwoCredentials),
        (user(&format!("client-key-data: {}", b64(KEY))), Refusal::TwoCredentials),
        (change(TOKEN, &format!("    client-key-data: {}\n", b64(KEY))), Refusal::IncompleteCertificate),
        (change(TOKEN, &format!("    client-certificate-data: {}\n", b64(CERT))), Refusal::IncompleteCertificate),
        (change("made.up.token", "\"made up\""), Refusal::Token),
        (change("made.up.token", "\"made\\r\\nX-Header:1\""), Refusal::Token),
        (change("made.up.token", "tökén"), Refusal::Token),
        (change("made.up.token", "[a]"), Refusal::Value),
        (change(&b64(CA), "bWFkZSB1cA=="), Refusal::Pem),
        (change(&b64(CA), &b64(&CA[..CA.len() - 8])), Refusal::Pem),
        (change(&b64(CA), "bWFkZSB1cA="), Refusal::Base64),
        (change(&b64(CA), "bWFkZSB1cB=="), Refusal::Base64),
        (change(&b64(CA), "bWFkZSB1cA==AAAA"), Refusal::Base64),
        (change(&b64(CA), "bW Fk"), Refusal::Base64),
        (change(&b64(CA), "bWF_"), Refusal::Base64),
        (change(&b64(CA), "b==="), Refusal::Base64),
        (change("name: c\n", "name: &a c\n"), Refusal::Anchor),
        (change("cluster: c\n", "cluster: *a\n"), Refusal::Alias),
        (change("name: c\n", "name: !!str c\n"), Refusal::Tag),
        (change("    user: u\n", "    <<: {}\n    user: u\n"), Refusal::MergeKey),
        (change("    user: u\n", "    user: u\n    user: u\n"), Refusal::DuplicateKey),
        (cluster("server: \"https://other.example.com\""), Refusal::DuplicateKey),
        (change("    user: u\n", "\tuser: u\n"), Refusal::Tab),
        (change("users:\n", "---\nusers:\n"), Refusal::SeveralDocuments),
        (change(TOKEN, &format!("{TOKEN}...\n")), Refusal::SeveralDocuments),
        (change("made.up.token", "\"made"), Refusal::UnterminatedQuote),
        (change("made.up.token", "\"\\q\""), Refusal::Escape),
        (change("made.up.token", "\"\\ud800\""), Refusal::Escape),
        (change("made.up.token", "made\n      up"), Refusal::Indentation),
        (change("made.up.token", "made: up"), Refusal::Syntax),
        (change("made.up.token", ">\n      made"), Refusal::Syntax),
        (change("name: c\n", "? name\n  : c\n"), Refusal::Syntax),
        (change("made.up.token", "made\u{2028}up"), Refusal::ControlCharacter),
        (change("made.up.token", "made\rup"), Refusal::ControlCharacter),
    ];
    for ((from, to), expected) in cases {
        assert!(small.contains(&from), "nothing to change: {from}");
        let text = small.replacen(&from, &to, 1);
        assert_eq!(refusal(&text), expected, "{text}");
    }
    for text in ["", "# nothing\n", "[]", "- a\n"] {
        assert_eq!(refusal(text), Refusal::NotKubeconfig, "{text}");
    }
}

#[test]
fn a_certificate_field_holds_certificates_and_nothing_else() {
    let with_ca = |pem: &str| fill_in(SMALL).replace(&b64(CA), &b64(pem));
    let with_certificate = |pem: &str| {
        let user = format!("    client-certificate-data: {}\n    client-key-data: {}\n", b64(pem), b64(KEY));
        fill_in(SMALL).replace("    token: made.up.token\n", &user)
    };
    let chain = format!("{CERT}\n \n{CA}{CA}\n");
    let crlf = CA.replace('\n', "\r\n");
    for pem in [CA, chain.as_str(), crlf.as_str()] {
        assert_eq!(accept(&with_ca(pem)).ca_pem, pem.as_bytes(), "{pem}");
        assert!(read(&with_certificate(pem), LIMIT).is_ok(), "{pem}");
    }
    let cases = [
        format!("{KEY}{CA}"),
        format!("{CA}{KEY}"),
        format!("{CA}{KEY}{CA}"),
        KEY.to_owned(),
        format!("# the authority\n{CA}"),
        format!("{CA}# the authority\n"),
        format!("{CA}made up\n{CA}"),
        CA.replace("-----BEGIN CERTIFICATE-----\n", &format!("-----BEGIN CERTIFICATE-----\n{KEY}")),
        CA.replace("CERTIFICATE", "TRUSTED CERTIFICATE"),
        format!("{CA}-----BEGIN CERTIFICATE-----\nbWFk\n"),
    ];
    for pem in cases.iter() {
        for text in [with_ca(pem), with_certificate(pem)] {
            assert_eq!(refusal(&text), Refusal::Pem, "{pem}");
        }
    }
}

#[test]
fn an_error_holds_a_line_and_a_fixed_text() {
    let text = fill_in(SMALL).replace("token: made.up.token", "password: made-up-secret");
    let error = read(&text, LIMIT).err().unwrap();
    assert_eq!(error, Error { refusal: Refusal::BasicAuth, line: 12 });
    assert_eq!(error.to_string(), "line 12: username and password are not accepted");
}

#[test]
fn hostile_input_is_refused() {
    let small = fill_in(SMALL);
    assert_eq!(read(&small, small.len() - 1).err().unwrap().refusal, Refusal::TooLarge);
    for deep in ["[".repeat(20_000), "{a: ".repeat(10_000), "- ".repeat(20_000) + "a"] {
        assert_eq!(refusal(&deep), Refusal::TooDeep);
    }
    let nested: String = (0..100).map(|i| format!("{}a:\n", " ".repeat(i))).collect();
    assert_eq!(refusal(&nested), Refusal::TooDeep);
    let long = small.replace("made.up.token", &"a".repeat(60_000));
    assert_eq!(token(&accept(&long)).len(), 60_000);
    let wide = format!("{{{}}}", (0..5_000).map(|i| format!("k{i}: 1")).collect::<Vec<_>>().join(","));
    assert_eq!(refusal(&wide), Refusal::UnknownKey);
}

#[test]
fn a_file_cut_at_any_byte_gives_no_other_credential() {
    // The token last in some, the server last in this one.
    let server_last = fill_in(
        "users:\n- name: u\n  user:\n    token: made.up.token\ncontexts:\n- name: x\n  context: {cluster: c, user: u}\nclusters:\n- name: c\n  cluster:\n    certificate-authority-data: {CA}\n    server: https://k8s.example.com:6443\n",
    );
    for good in [fill_in(SMALL), fill_in(KUBECTL), fill_in(KUBEADM), fill_in(JSON), server_last] {
        let trimmed = |master: &Master| {
            let (server, ca, certificate, secret) = parts(master);
            (server, ca.trim_ascii_end().to_vec(), certificate.trim_ascii_end().to_vec(), secret.trim_ascii_end().to_vec())
        };
        let whole = trimmed(&accept(&good));
        for end in 0..good.len() {
            let cut = &good[..end];
            let Ok(master) = read(cut, LIMIT) else { continue };
            let mut got = trimmed(&master);
            // The one cut no reader can see: a shorter `server` or `token` that the text ends with.
            // The import's request to the cluster is what finds it.
            if whole.0.starts_with(&got.0) && cut.ends_with(&got.0) {
                got.0.clone_from(&whole.0);
            }
            let is_token = matches!(master.credential, Credential::Token(_));
            if is_token && whole.3.starts_with(&got.3) && cut.as_bytes().ends_with(&got.3) {
                got.3.clone_from(&whole.3);
            }
            assert!(got == whole, "cut at {end}:\n{cut}");
        }
    }
}

#[test]
fn a_changed_byte_does_not_panic() {
    for good in [fill_in(SMALL), fill_in(JSON)] {
        for at in 0..good.len() {
            for replacement in "\n\r\t :-#\"'\\{}[],&*!|>?=a0\0é".chars() {
                let mut text = good.clone();
                text.replace_range(at..at + 1, replacement.encode_utf8(&mut [0; 4]));
                let _ = read(&text, LIMIT);
            }
        }
    }
}

fn issue(name: &str, token: &str) -> Result<Secret, Error> {
    write(&Issued {
        cluster: name,
        user: name,
        server: "https://[2001:db8::1]:6443",
        ca_pem: CA.as_bytes(),
        namespace: "example-ns",
        token: &Secret::copy_of(token.as_bytes()),
    })
}

#[test]
fn writes_the_form_of_the_contract() {
    let written = issue("example", "made.up.token").unwrap();
    let ca = b64(CA);
    let expected = format!(
        "apiVersion: v1\nkind: Config\n\
         clusters: [{{name: \"example\", cluster: {{server: \"https://[2001:db8::1]:6443\", certificate-authority-data: {ca}}}}}]\n\
         users: [{{name: \"example\", user: {{token: \"made.up.token\"}}}}]\n\
         contexts: [{{name: \"example\", context: {{cluster: \"example\", user: \"example\", namespace: \"example-ns\"}}}}]\n\
         current-context: \"example\"\n"
    );
    assert_eq!(written.as_bytes(), expected.as_bytes());
}

#[test]
fn what_is_written_is_read_back() {
    let names = [
        "example",
        "a\"b'c",
        "a: b # c",
        "x\", user: {exec: {}}, y: \"",
        "two\nlines\r\n---\n",
        "back\\slash\\",
        "{[&*!|>%@`",
        "null",
        "tab\there \u{0}\u{7f}\u{85}\u{2028}\u{2029}\u{feff}\u{fffe} é 𝄞",
    ];
    for name in names {
        let written = issue(name, "a\"b\\c:#{}'").unwrap();
        let text = std::str::from_utf8(written.as_bytes()).unwrap();
        assert_eq!(text.lines().count(), 6, "{text}");
        let master = accept(text);
        assert_eq!(master.server, "https://[2001:db8::1]:6443");
        assert_eq!(master.ca_pem, CA.as_bytes());
        assert_eq!(token(&master), b"a\"b\\c:#{}'");
        let Node::Mapping(root) = yaml::parse(text).unwrap() else { panic!() };
        let current = root.iter().find(|entry| entry.key == "current-context").unwrap();
        assert_eq!(scalar(current).unwrap().unwrap().text(), name);
    }
}

#[test]
fn what_would_be_refused_is_not_written() {
    assert_eq!(issue("example", "two words").err().unwrap().refusal, Refusal::Token);
    assert_eq!(issue("example", "a\nb").err().unwrap().refusal, Refusal::Token);
    assert_eq!(issue("example", "").err().unwrap().refusal, Refusal::Token);
    assert_eq!(issue("", "made.up").err().unwrap().refusal, Refusal::Value);
}

#[test]
fn base64_of_rfc_4648() {
    let vectors = [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")];
    for (plain, coded) in vectors {
        assert_eq!(b64(plain), coded);
        let mut decoder = base64::Decoder::default();
        let mut out = Vec::new();
        coded.bytes().for_each(|byte| decoder.push(byte, &mut |byte| out.push(byte)));
        assert!(decoder.valid());
        assert_eq!(out, plain.as_bytes());
    }
}
