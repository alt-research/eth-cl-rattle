use crate::igd::{self, Answer, CONFLICT};
use crate::pmp::{self, Refusal};
use crate::ssdp;
use crate::xml::{Item, items, text_of};
use crate::*;

const DESCRIPTION: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <specVersion><major>1</major><minor>0</minor></specVersion>
 <device>
  <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <serviceList>
   <service>
    <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
    <controlURL>/ctl/L3F</controlURL>
   </service>
  </serviceList>
  <deviceList><device>
   <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
   <deviceList><device>
    <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
    <serviceList>
     <service>
      <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
      <controlURL>/ctl/PPPConn</controlURL>
     </service>
     <service>
      <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
      <serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
      <controlURL>/ctl/IPConn?a=1&amp;b=2</controlURL>
      <SCPDURL>/WANIPCn.xml</SCPDURL>
     </service>
    </serviceList>
   </device></deviceList>
  </device></deviceList>
 </device>
</root>"#;

fn router() -> Place {
    Place::read("http://192.168.1.1:5000/rootDesc.xml").unwrap()
}

#[test]
fn reads_addresses() {
    assert_eq!(read_ipv4("192.168.1.1"), Some([192, 168, 1, 1]));
    for bad in [
        "",
        "1.2.3",
        "1.2.3.4.5",
        "256.1.1.1",
        "1..2.3",
        "a.b.c.d",
        "+1.2.3.4",
        "1.2.3.4 ",
        "0001.2.3.4",
    ] {
        assert_eq!(read_ipv4(bad), None, "{bad}");
    }
    assert_eq!(ipv4_text([10, 0, 0, 255]), "10.0.0.255");
    assert!(is_local([192, 168, 0, 1]) && is_local([172, 31, 0, 1]) && is_local([10, 1, 2, 3]));
    assert!(!is_local([172, 32, 0, 1]) && !is_local([8, 8, 8, 8]));
    assert!(is_public([8, 8, 8, 8]) && is_public([1, 2, 3, 4]));
    for special in [
        [100, 64, 0, 1],
        [192, 168, 1, 1],
        [127, 0, 0, 1],
        [169, 254, 1, 1],
        [0, 1, 2, 3],
        [224, 0, 0, 1],
        [255, 255, 255, 255],
        [203, 0, 113, 5],
        [198, 18, 0, 1],
        [192, 0, 2, 1],
    ] {
        assert!(!is_public(special), "{special:?}");
    }
}

#[test]
fn follows_only_literal_addresses() {
    let place = router();
    assert_eq!(
        (place.ip, place.port, place.path.as_str()),
        ([192, 168, 1, 1], 5000, "/rootDesc.xml")
    );
    assert_eq!(Place::read("HTTP://10.0.0.1").unwrap().port, 80);
    assert_eq!(place.url(), "http://192.168.1.1:5000/rootDesc.xml");
    for bad in [
        "https://192.168.1.1/x",
        "http://router.local:5000/x",
        "http://user@192.168.1.1/x",
        "http://[fe80::1]:5000/x",
        "http://192.168.1.1:0/x",
        "http://192.168.1.1:65536/x",
        "http://192.168.1.1:/x",
        "http://192.168.1.1/a b",
        "http://192.168.1.1/a\r\nHost: evil",
        "ftp://192.168.1.1/",
    ] {
        assert_eq!(Place::read(bad), None, "{bad:?}");
    }
    let long = format!("http://192.168.1.1/{}", "a".repeat(600));
    assert_eq!(Place::read(&long), None);
    assert_eq!(
        place.join("/ctl").unwrap().url(),
        "http://192.168.1.1:5000/ctl"
    );
    assert_eq!(
        place.join("ctl").unwrap().url(),
        "http://192.168.1.1:5000/ctl"
    );
    assert_eq!(place.join("http://10.9.9.9:1/x").unwrap().ip, [10, 9, 9, 9]);
    assert_eq!(place.join("/a b"), None);
}

#[test]
fn reads_answers_to_searches() {
    let search = String::from_utf8(ssdp::search()).unwrap();
    assert!(search.starts_with("M-SEARCH * HTTP/1.1\r\n"));
    assert!(
        search.contains("MAN: \"ssdp:discover\"\r\n")
            && search.contains("ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n")
    );
    assert!(search.ends_with("\r\n\r\n"));
    let answer = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nlocation: http://192.168.1.1:5000/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:x\r\n\r\n";
    assert_eq!(ssdp::location(answer), Some(router()));
    // Not from a gateway, not a success, or without an address that may be followed.
    let printer = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.9/d.xml\r\nST: urn:schemas-upnp-org:device:Printer:1\r\n\r\n";
    assert_eq!(ssdp::location(printer), None);
    let refused = b"HTTP/1.1 404 Not Found\r\nLOCATION: http://192.168.1.1/d.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    assert_eq!(ssdp::location(refused), None);
    let named = b"HTTP/1.1 200 OK\r\nLOCATION: http://evil.example/d.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    assert_eq!(ssdp::location(named), None);
    // Cut off, empty, not text, too long.
    for cut in 0..answer.len() {
        let part = &answer[..cut];
        if let Some(place) = ssdp::location(part) {
            assert_eq!(place.ip, [192, 168, 1, 1]);
        }
    }
    assert_eq!(ssdp::location(&[0xff, 0xfe, 0x00]), None);
    let mut long = answer.to_vec();
    long.extend(vec![b'x'; ssdp::MOST_ANSWER]);
    assert_eq!(ssdp::location(&long), None);
}

#[test]
fn scans_xml() {
    let found = items(b"<?xml version=\"1.0\"?><!-- x --><a:b x='1>2' y=\"/\"><c/>  t &lt;&#65;&#x42;&bad; </a:b>").unwrap();
    assert_eq!(
        found,
        vec![
            Item::Start("b".to_string()),
            Item::Start("c".to_string()),
            Item::End("c".to_string()),
            Item::Text("t <AB&bad;".to_string()),
            Item::End("b".to_string()),
        ]
    );
    assert_eq!(text_of(&found, "b"), None);
    assert_eq!(
        text_of(&items(b"<x><y>1</y></x>").unwrap(), "y").as_deref(),
        Some("1")
    );
    // A tag that isn't ended, a name with what no name has, and too much.
    for bad in [&b"<a"[..], b"<a x=\"1", b"< a>", b"<a\x01>", b"<>"] {
        assert_eq!(items(bad), None, "{:?}", String::from_utf8_lossy(bad));
    }
    assert!(items(&vec![b' '; xml::MOST_DOCUMENT + 1]).is_none());
    assert!(items(&b"<a/>".repeat(3000)).is_none());
    // Long names and texts are cut or refused, not kept whole.
    let long_name = format!("<{}>", "n".repeat(100));
    assert!(items(long_name.as_bytes()).is_none());
    let long_text = format!("<a>{}</a>", "t".repeat(5000));
    let found = items(long_text.as_bytes()).unwrap();
    assert_eq!(text_of(&found, "a").unwrap().len(), 1024);
}

#[test]
fn finds_the_service() {
    let service = igd::service(&router(), DESCRIPTION.as_bytes()).unwrap();
    assert_eq!(
        service.kind,
        "urn:schemas-upnp-org:service:WANIPConnection:1"
    );
    assert_eq!(
        service.control.url(),
        "http://192.168.1.1:5000/ctl/IPConn?a=1&b=2"
    );
    assert!(!service.picks_ports());
    // A base on the same host is used, and one elsewhere isn't.
    let based = DESCRIPTION.replace(
        "<specVersion>",
        "<URLBase>http://192.168.1.1:80/</URLBase><specVersion>",
    );
    assert_eq!(
        igd::service(&router(), based.as_bytes())
            .unwrap()
            .control
            .port,
        80
    );
    let elsewhere = DESCRIPTION.replace(
        "<specVersion>",
        "<URLBase>http://10.0.0.1:80/</URLBase><specVersion>",
    );
    assert_eq!(
        igd::service(&router(), elsewhere.as_bytes())
            .unwrap()
            .control
            .port,
        5000
    );
    // A control on another host isn't followed: the service over PPP is taken then.
    let away = DESCRIPTION.replace("/ctl/IPConn?a=1&amp;b=2", "http://8.8.8.8/ctl");
    assert_eq!(
        igd::service(&router(), away.as_bytes())
            .unwrap()
            .control
            .path,
        "/ctl/PPPConn"
    );
    let v2 = DESCRIPTION.replace("WANIPConnection:1", "WANIPConnection:2");
    assert!(
        igd::service(&router(), v2.as_bytes())
            .unwrap()
            .picks_ports()
    );
    assert_eq!(igd::service(&router(), b"<root><device/></root>"), None);
    for cut in 0..DESCRIPTION.len() {
        if let Some(service) = igd::service(&router(), &DESCRIPTION.as_bytes()[..cut]) {
            assert_eq!(service.control.ip, [192, 168, 1, 1]);
        }
    }
}

#[test]
fn makes_and_reads_actions() {
    let service = igd::service(&router(), DESCRIPTION.as_bytes()).unwrap();
    let add = igd::add(
        &service,
        Protocol::Udp,
        9000,
        9001,
        [192, 168, 1, 20],
        3600,
        false,
    );
    assert_eq!(
        add.soap_action,
        "\"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping\""
    );
    let body = String::from_utf8(add.body).unwrap();
    assert!(body.contains("<u:AddPortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"><NewRemoteHost></NewRemoteHost><NewExternalPort>9000</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>9001</NewInternalPort><NewInternalClient>192.168.1.20</NewInternalClient><NewEnabled>1</NewEnabled>"));
    assert!(body.contains("<NewLeaseDuration>3600</NewLeaseDuration></u:AddPortMapping>"));
    let any = igd::add(&service, Protocol::Tcp, 9000, 9000, [10, 0, 0, 2], 0, true);
    assert!(any.soap_action.ends_with("#AddAnyPortMapping\""));
    let delete = String::from_utf8(igd::delete(&service, Protocol::Tcp, 9001).body).unwrap();
    assert!(
        delete.contains("<u:DeletePortMapping")
            && delete
                .contains("<NewExternalPort>9001</NewExternalPort><NewProtocol>TCP</NewProtocol>")
    );
    assert!(
        igd::ask_address(&service)
            .soap_action
            .ends_with("#GetExternalIPAddress\"")
    );

    let ok = b"<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"x\"><s:Body><u:GetExternalIPAddressResponse xmlns:u=\"y\"><NewExternalIPAddress>81.2.3.4</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
    let Answer::Done(found) = igd::read(200, ok) else {
        panic!()
    };
    assert_eq!(igd::address_of(&found), Some([81, 2, 3, 4]));
    let fault = b"<s:Envelope><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>";
    assert_eq!(igd::read(500, fault), Answer::Refused(CONFLICT));
    assert_eq!(igd::read(500, b"<a/>"), Answer::Refused(0));
    assert_eq!(igd::read(404, ok), Answer::Bad);
    assert_eq!(igd::read(200, b"<a"), Answer::Bad);
    assert_eq!(
        igd::read(200, &vec![b'a'; igd::MOST_ANSWER + 1]),
        Answer::Bad
    );
    let picked = b"<s:Envelope><s:Body><u:AddAnyPortMappingResponse><NewReservedPort>40123</NewReservedPort></u:AddAnyPortMappingResponse></s:Body></s:Envelope>";
    let Answer::Done(found) = igd::read(200, picked) else {
        panic!()
    };
    assert_eq!(igd::port_of(&found), Some(40123));
    for bad in [
        "<NewReservedPort>0</NewReservedPort>",
        "<NewReservedPort>70000</NewReservedPort>",
        "<NewExternalIPAddress>1.2.3</NewExternalIPAddress>",
    ] {
        let found = items(bad.as_bytes()).unwrap();
        assert_eq!(
            (igd::port_of(&found), igd::address_of(&found)),
            (None, None),
            "{bad}"
        );
    }
    for cut in 0..ok.len() {
        if let Answer::Done(found) = igd::read(200, &ok[..cut]) {
            assert!(matches!(igd::address_of(&found), None | Some(_)));
        }
    }
}

#[test]
fn talks_nat_pmp() {
    assert_eq!(
        pmp::ask(Protocol::Tcp, 9001, 9001, 3600),
        [0, 2, 0, 0, 0x23, 0x29, 0x23, 0x29, 0, 0, 0x0e, 0x10]
    );
    assert_eq!(
        pmp::ask(Protocol::Udp, 9000, 0, 0),
        [0, 1, 0, 0, 0x23, 0x28, 0, 0, 0, 0, 0, 0]
    );
    let address = [0, 128, 0, 0, 0, 0, 1, 0, 81, 2, 3, 4];
    assert_eq!(pmp::read_address(&address), Ok(([81, 2, 3, 4], 256)));
    let grant = [
        0, 130, 0, 0, 0, 0, 0, 9, 0x23, 0x29, 0x9c, 0x40, 0, 0, 0x0e, 0x10,
    ];
    assert_eq!(
        pmp::read_grant(&grant, Protocol::Tcp, 9001),
        Ok(pmp::Grant {
            external: 40000,
            lifetime: 3600,
            epoch: 9
        })
    );
    // Another internal port, another protocol, a refusal, another version, cut off.
    assert_eq!(
        pmp::read_grant(&grant, Protocol::Tcp, 9000),
        Err(Refusal::Other)
    );
    assert_eq!(
        pmp::read_grant(&grant, Protocol::Udp, 9001),
        Err(Refusal::Other)
    );
    let mut refused = grant;
    refused[3] = 2;
    assert_eq!(
        pmp::read_grant(&refused, Protocol::Tcp, 9001),
        Err(Refusal::Code(2))
    );
    let mut newer = address;
    newer[0] = 2;
    assert_eq!(pmp::read_address(&newer), Err(Refusal::Other));
    for cut in 0..grant.len() {
        assert_eq!(
            pmp::read_grant(&grant[..cut], Protocol::Tcp, 9001),
            Err(Refusal::Other)
        );
    }
    for cut in 0..address.len() {
        assert_eq!(pmp::read_address(&address[..cut]), Err(Refusal::Other));
    }
    assert_eq!(pmp::read_address(&[0; 100]), Err(Refusal::Other));
    // A request that comes back, as from a node that isn't a gateway.
    assert_eq!(pmp::read_address(&pmp::ASK_ADDRESS), Err(Refusal::Other));
}

#[test]
fn finds_the_default_gateway() {
    let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
        eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
        wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
        eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
    assert_eq!(default_gateway(table), Some([10, 0, 0, 1]));
    let down = table.replace("0003\t0\t0\t100\t00000000", "0002\t0\t0\t100\t00000000");
    assert_eq!(default_gateway(&down), Some([192, 168, 1, 1]));
    assert_eq!(default_gateway("Iface\n"), None);
    assert_eq!(
        default_gateway("Iface\neth0\tzz\t0101A8C0\t0003\t0\t0\t1\t00000000\n"),
        None
    );
    for cut in 0..table.len() {
        let _ = default_gateway(&table[..cut]);
    }
}

#[test]
fn renews_and_waits() {
    assert_eq!(renewal(1000, 3600), 1000 + 1_800_000);
    assert_eq!(renewal(0, 0), 1_800_000);
    assert_eq!(renewal(0, 10), 60_000);
    assert_eq!(retry(0, 0), 30_000);
    assert_eq!(retry(0, 2), 120_000);
    assert_eq!(retry(0, 100), 1_800_000);
    assert_eq!(renewal(u64::MAX, 3600), u64::MAX);
}
