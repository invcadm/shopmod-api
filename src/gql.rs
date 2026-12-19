//! GraphQL documents ported byte-for-byte from `ap.py`.
//!
//! Keep the composition structure identical to the Python module so the unit
//! tests can evaluate the Python string expressions in `ap.py` and assert
//! equality with these constants.

use once_cell::sync::Lazy;

pub const PROPOSAL_VARS: &str = concat!(
    "$sessionInput:SessionTokenInput!,",
    "$delivery:DeliveryTermsInput,$discounts:DiscountTermsInput,",
    "$payment:PaymentTermInput,$merchandise:MerchandiseTermInput,",
    "$buyerIdentity:BuyerIdentityTermInput,$taxes:TaxTermInput,",
    "$checkpointData:String,$queueToken:String,",
    "$reduction:ReductionInput,",
    "$availableRedeemables:AvailableRedeemablesInput,",
    "$tip:TipTermInput,$note:NoteInput,",
    "$localizationExtension:LocalizationExtensionInput,",
    "$nonNegotiableTerms:NonNegotiableTermsInput,",
    "$scriptFingerprint:ScriptFingerprintInput,",
    "$transformerFingerprintV2:String,",
    "$optionalDuties:OptionalDutiesInput,$attribution:AttributionInput,",
    "$captcha:CaptchaInput,$poNumber:String,",
    "$saleAttributions:SaleAttributionsInput,",
    "$alternativePaymentCurrency:AlternativePaymentCurrencyInput,",
    "$deliveryExpectations:DeliveryExpectationTermsInput,",
    "$memberships:MembershipsInput,",
    "$cartMetafields:[CartMetafieldOperationInput!]"
);

pub const PROPOSAL_ARGS: &str = concat!(
    "delivery:$delivery,discounts:$discounts,payment:$payment,",
    "merchandise:$merchandise,buyerIdentity:$buyerIdentity,taxes:$taxes,",
    "reduction:$reduction,availableRedeemables:$availableRedeemables,",
    "tip:$tip,note:$note,poNumber:$poNumber,",
    "nonNegotiableTerms:$nonNegotiableTerms,",
    "localizationExtension:$localizationExtension,",
    "scriptFingerprint:$scriptFingerprint,",
    "transformerFingerprintV2:$transformerFingerprintV2,",
    "optionalDuties:$optionalDuties,attribution:$attribution,",
    "captcha:$captcha,saleAttributions:$saleAttributions,",
    "alternativePaymentCurrency:$alternativePaymentCurrency,",
    "deliveryExpectations:$deliveryExpectations,",
    "memberships:$memberships,",
    "cartMetafields:$cartMetafields"
);

pub const SELLER_PROPOSAL_FIELDS: &str = concat!(
    "sellerProposal{",
    "runningTotal{...on MoneyValueConstraint{value{amount currencyCode}}}",
    "total{...on MoneyValueConstraint{value{amount currencyCode}}}",
    "delivery{__typename ",
    "...on FilledDeliveryTerms{deliveryLines{",
    "availableDeliveryStrategies{__typename ",
    "...on CompleteDeliveryStrategy{handle title ",
    "amount{...on MoneyValueConstraint{value{amount currencyCode}}}",
    "estimatedTimeInTransit{...on IntValueConstraint{value}}}}",
    "selectedDeliveryStrategy{__typename ",
    "...on CompleteDeliveryStrategy{handle title ",
    "amount{...on MoneyValueConstraint{value{amount currencyCode}}}}}}}}",
    "tax{__typename ",
    "...on FilledTaxTerms{totalTaxAmount{...on MoneyValueConstraint{value{amount currencyCode}}}}}",
    "payment{__typename ",
    "...on FilledPaymentTerms{availablePaymentLines{",
    "paymentMethod{__typename ",
    "...on PaymentProvider{paymentMethodIdentifier name extensibilityDisplayName}",
    "...on CustomerCreditCardPaymentMethod{paymentMethodIdentifier displayLastDigits brand}}}}}",
    "__typename}"
);

pub const RECEIPT_FRAGMENT: &str = concat!(
    "fragment ReceiptDetails on Receipt{",
    "...on ProcessedReceipt{id token __typename}",
    "...on ProcessingReceipt{id pollDelay __typename}",
    "...on WaitingReceipt{id pollDelay __typename}",
    "...on ActionRequiredReceipt{id action{",
    "...on CompletePaymentChallenge{offsiteRedirect url __typename}",
    "...on CompletePaymentChallengeV2{challengeType challengeData __typename}",
    "__typename}timeout{millisecondsRemaining __typename}__typename}",
    "...on FailedReceipt{id processingError{",
    "...on InventoryClaimFailure{__typename}",
    "...on InventoryReservationFailure{__typename}",
    "...on OrderCreationFailure{paymentsHaveBeenReverted __typename}",
    "...on PaymentFailed{code messageUntranslated __typename}",
    "__typename}__typename}__typename}"
);

pub static QUERY_PROPOSAL_SHIPPING: Lazy<String> = Lazy::new(|| {
    [
        "query Proposal(",
        PROPOSAL_VARS,
        "){session(sessionInput:$sessionInput){negotiate(input:{purchaseProposal:{",
        PROPOSAL_ARGS,
        "},",
        "checkpointData:$checkpointData,queueToken:$queueToken})",
        "{__typename result{__typename ",
        "...on NegotiationResultAvailable{checkpointData queueToken sessionToken ",
        SELLER_PROPOSAL_FIELDS,
        "}",
        "...on CheckpointDenied{redirectUrl}",
        "...on Throttled{pollAfter queueToken pollUrl}",
        "...on TooManyRequests{__typename}",
        "...on NegotiationResultFailed{__typename}}",
        "errors{code localizedMessage nonLocalizedMessage __typename}}}}",
    ]
    .concat()
});

pub static QUERY_PROPOSAL_DELIVERY: Lazy<String> = Lazy::new(|| {
    [
        "query Proposal(",
        PROPOSAL_VARS,
        "){session(sessionInput:$sessionInput){negotiate(input:{purchaseProposal:{",
        PROPOSAL_ARGS,
        "},",
        "checkpointData:$checkpointData,queueToken:$queueToken})",
        "{__typename result{__typename ",
        "...on NegotiationResultAvailable{checkpointData queueToken sessionToken ",
        SELLER_PROPOSAL_FIELDS,
        "}",
        "...on CheckpointDenied{redirectUrl}",
        "...on Throttled{pollAfter queueToken pollUrl}",
        "...on TooManyRequests{__typename}",
        "...on SubmittedForCompletion{receipt{...ReceiptDetails}}",
        "...on NegotiationResultFailed{__typename}}",
        "errors{code localizedMessage nonLocalizedMessage __typename}}}}",
        RECEIPT_FRAGMENT,
    ]
    .concat()
});

pub static MUTATION_SUBMIT: Lazy<String> = Lazy::new(|| {
    [
        "mutation SubmitForCompletion(",
        "$input:NegotiationInput!,$attemptToken:String!,",
        "$metafields:[MetafieldInput!],",
        "$postPurchaseInquiryResult:PostPurchaseInquiryResultCode,",
        "$analytics:AnalyticsInput)",
        "{submitForCompletion(input:$input attemptToken:$attemptToken ",
        "metafields:$metafields ",
        "postPurchaseInquiryResult:$postPurchaseInquiryResult ",
        "analytics:$analytics){",
        "...on SubmitSuccess{receipt{...ReceiptDetails}__typename}",
        "...on SubmitAlreadyAccepted{receipt{...ReceiptDetails}__typename}",
        "...on SubmitFailed{reason __typename}",
        "...on SubmitRejected{",
        "errors{code localizedMessage nonLocalizedMessage __typename}__typename}",
        "...on Throttled{pollAfter pollUrl queueToken __typename}",
        "...on CheckpointDenied{redirectUrl __typename}",
        "...on SubmittedForCompletion{receipt{...ReceiptDetails}__typename}",
        "...on TooManyRequests{__typename}",
        "...on TooManyAttempts{__typename}",
        "__typename}}",
        RECEIPT_FRAGMENT,
    ]
    .concat()
});

pub static QUERY_POLL: Lazy<String> = Lazy::new(|| {
    [
        "query PollForReceipt($receiptId:ID!,$sessionToken:String!)",
        "{receipt(receiptId:$receiptId,sessionInput:{sessionToken:$sessionToken})",
        "{...ReceiptDetails __typename}}",
        RECEIPT_FRAGMENT,
    ]
    .concat()
});
