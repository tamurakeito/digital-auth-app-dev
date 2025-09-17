import * as crypto from 'crypto';

const SIGN_TRANSACTIONS_ENDPOINT = "https://sb-auth-and-sign.go.jp/api/sign-transactions";
const CLIENT_ID = "5ea84057-db5d-40c0-9864-f363269b0157";


// 参考：ハッシュ値の作成方法の例
// 以下の「xx市ZZ申請」データを署名するケースにおいて説明します。

// 以下の<申請書>タグを対象としてダイジェスト値を生成し、Base64形式に変換する
// <SignedInfo>の<DigestValue>タグに1.のBase64形式のメッセージダイジェスト値を設定する
// <SignedInfo>タグが構成するXMLを対象にカードAPライブラリ（電子証明書取得機能）によって署名する。
// 3.の署名情報をBase64形式に変換して、<SignatureValue>タグに設定する
// 3.の署名用電子証明書をBase64形式に変換して、<X509Certificate>タグに設定する。
// 【xx市ZZ申請】	
// ```xml
// <?xml version="1.0" encoding="UTF-8"?>
// <ZZ申請情報>
//   <申請書>
//     <申請日>2025/02/04</申請日>
//     <申請時間>13:46:00</申請時間>
//     <申請ID>XXXX</申請ID>
//     <サービスID>000001</サービスID>
//     <利用者情報>
//       <住所>神奈川県横浜市</住所>
//       <氏名>住民太郎</氏名>
//       <生年月日>19980720</生年月日>
//       <性別>1</性別>
//     </利用者情報>
//   </申請書>
//   <Signature>
//     <SignedInfo>
//       <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></CanonicalizationMethod>
//       <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod>
//       <Reference>
//         <Transforms>
//           <Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></Transform>
//           <Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></Transform>
//         </Transforms>
//         <DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>
//         <DigestValue>**メッセージダイジェスト値（base64)**</DigestValue>
//       </Reference>
//     </SignedInfo>
//     <SignatureValue>**署名値(base64)**</SignatureValue>
//     <KeyInfo>
//       <X509Data>
//         <X509Certificate>**電子証明書(base64)**</X509Certificate>
//       </X509Data>
//     </KeyInfo>
//   </Signature>
// </利用者同意申請情報>
// ```
// XML Canonicalization (C14N) を簡易実装
function canonicalizeXml(xmlString: string): string {
    return xmlString
        // 改行・タブ・連続する空白を正規化
        .replace(/\r\n|\r/g, '\n')
        .replace(/\t/g, ' ')
        .replace(/\s+/g, ' ')
        // タグ間の空白を除去
        .replace(/>\s+</g, '><')
        .trim();
}

function generateDataHash(xmlData: string): string {
    // Step 1: XML Canonicalization (C14N) を適用
    const canonicalizedXml = canonicalizeXml(xmlData);

    // Step 2: SHA256ハッシュを生成（XMLのメッセージダイジェスト値作成）
    const hash = crypto.createHash('sha256').update(canonicalizedXml, 'utf8').digest();

    // Step 3: Base64エンコード（DigestValueに設定する値）
    return hash.toString('base64');
}

export const executeSignTransactions = async (access_token: string): Promise<{sign_transaction_id: string} | undefined> => {
    if (!access_token) {
        console.error('Access token is required. Please provide it as a command line argument.');
        return undefined;
    }

    // サンプルのXMLデータ（<申請書>タグの内容）
    const xmlData = `<申請書>
    <申請日>2025/02/04</申請日>
    <申請時間>13:46:00</申請時間>
    <申請ID>XXXX</申請ID>
    <サービスID>000001</サービスID>
    <利用者情報>
      <住所>神奈川県横浜市</住所>
      <氏名>住民太郎</氏名>
      <生年月日>19980720</生年月日>
      <性別>1</性別>
    </利用者情報>
  </申請書>`;

    // XML Canonicalization + SHA256 + Base64でハッシュ化
    const dataHash = generateDataHash(xmlData);

    console.log('Canonicalized XML Hash:', dataHash);

    const requestBody = {
        client_id: CLIENT_ID,
        title: "登録申請書(法人)",
        identification_code: "6391",
        data: dataHash,
    };

    const requestOptions = {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${access_token}`
        },
        body: JSON.stringify(requestBody)
    };

    console.log('Request Options:', requestOptions);

    try {
        const response = await fetch(SIGN_TRANSACTIONS_ENDPOINT, requestOptions);

        const responseText = await response.text();

        console.log('Status:', response.status);
        console.log('Headers:', Object.fromEntries(response.headers.entries()));
        console.log('Response:', responseText);

        if (response.ok) {
            try {
                const responseData = JSON.parse(responseText);
                console.log('Sign Transaction Response:', responseData);
                return { sign_transaction_id: responseData.sign_transaction_id };
            } catch (parseError) {
                console.log('Response (as text):', responseText);
                return undefined;
            }
        } else {
            console.error('Sign transaction failed with status:', response.status);
            try {
                const errorData = JSON.parse(responseText);
                console.error('Error details:', errorData);
            } catch {
                console.error('Raw error response:', responseText);
            }
            return undefined;
        }
    } catch (error) {
        console.error('Error executing sign transaction:', error);
        return undefined;
    }
}