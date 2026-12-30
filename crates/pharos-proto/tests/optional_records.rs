use pharos_proto::{BuildError, Class, Message, MessageBuilder, Name, NameRef, Section, Type};

#[test]
fn optional_rrset_overflow_rolls_back_data_and_tc() {
    let owner: Name = "optional.example.".parse().unwrap();
    let owner = NameRef::parse(owner.as_wire(), 0).unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x8400).unwrap();
    builder.question(owner, Type::A, Class::IN).unwrap();
    builder
        .record(
            Section::Answer,
            owner,
            Type::A,
            Class::IN,
            60,
            &[192, 0, 2, 1],
        )
        .unwrap();
    let included = builder
        .try_optional(|builder| {
            for octet in 0..40 {
                if !builder.record(
                    Section::Additional,
                    owner,
                    Type::A,
                    Class::IN,
                    60,
                    &[192, 0, 2, octet],
                )? {
                    return Ok::<_, BuildError>(None);
                }
            }
            Ok(Some(()))
        })
        .unwrap();
    assert_eq!(included, None);
    assert!(
        builder
            .record(
                Section::Additional,
                owner,
                Type::TXT,
                Class::IN,
                60,
                b"\x01x"
            )
            .unwrap()
    );
    let response = Message::parse(builder.finish()).unwrap();
    assert_eq!(response.answers().count(), 1);
    assert_eq!(response.additionals().count(), 1);
    assert_eq!(response.additionals().next().unwrap().rtype, Type::TXT);
    assert!(!response.tc());
}

fn owner(text: &str) -> Name {
    text.parse().unwrap()
}

fn additional(
    builder: &mut MessageBuilder<'_, Vec<u8>>,
    name: &Name,
    rtype: Type,
    rdata: &[u8],
) -> bool {
    builder
        .record(
            Section::Additional,
            name.as_name_ref(),
            rtype,
            Class::IN,
            60,
            rdata,
        )
        .unwrap()
}

// RFC 2181 §9: an Additional RRset that does not fit is omitted whole, without TC.
#[test]
fn additional_rrset_that_does_not_fit_is_omitted_whole() {
    let (x, y) = (owner("x.example."), owner("y.example."));
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x8400).unwrap();
    builder
        .question(x.as_name_ref(), Type::MX, Class::IN)
        .unwrap();
    assert!(additional(&mut builder, &x, Type::A, &[192, 0, 2, 1]));
    assert!(additional(&mut builder, &y, Type::A, &[192, 0, 2, 2]));
    assert!(additional(&mut builder, &x, Type::AAAA, &[1; 16]));
    // `y` A is split around another RRset, so everything from its first member goes.
    while additional(&mut builder, &y, Type::A, &[192, 0, 2, 3]) {}
    let response = Message::parse(builder.finish()).unwrap();
    let kept: Vec<_> = response
        .additionals()
        .map(|rr| (rr.name.to_string(), rr.rtype))
        .collect();
    assert_eq!(kept, [("x.example.".to_owned(), Type::A)]);
    assert!(!response.tc());
}

// An atomic optional group only rolls back its own records.
#[test]
fn optional_group_overflow_keeps_earlier_records_of_the_same_rrset() {
    let x = owner("x.example.");
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x8400).unwrap();
    builder
        .question(x.as_name_ref(), Type::MX, Class::IN)
        .unwrap();
    assert!(additional(&mut builder, &x, Type::A, &[192, 0, 2, 1]));
    let added = builder
        .try_optional(|builder| {
            while additional(builder, &x, Type::A, &[192, 0, 2, 2]) {}
            Ok::<Option<()>, BuildError>(None)
        })
        .unwrap();
    assert_eq!(added, None);
    let response = Message::parse(builder.finish()).unwrap();
    assert_eq!(response.additionals().count(), 1);
}
