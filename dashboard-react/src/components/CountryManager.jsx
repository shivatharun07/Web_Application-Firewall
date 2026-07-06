import React, { useState } from 'react';
import api from '../services/api';

// ISO 3166-1 alpha-2 display names (common subset)
const COUNTRY_NAMES = {
    AF:"Afghanistan",  AL:"Albania",      DZ:"Algeria",      AD:"Andorra",
    AO:"Angola",       AR:"Argentina",    AM:"Armenia",      AU:"Australia",
    AT:"Austria",      AZ:"Azerbaijan",   BH:"Bahrain",      BD:"Bangladesh",
    BY:"Belarus",      BE:"Belgium",      BZ:"Belize",       BJ:"Benin",
    BT:"Bhutan",       BO:"Bolivia",      BA:"Bosnia",       BW:"Botswana",
    BR:"Brazil",       BN:"Brunei",       BG:"Bulgaria",     BF:"Burkina Faso",
    BI:"Burundi",      CV:"Cabo Verde",   KH:"Cambodia",     CM:"Cameroon",
    CA:"Canada",       CF:"C. African R.",TD:"Chad",         CL:"Chile",
    CN:"China",        CO:"Colombia",     KM:"Comoros",      CG:"Congo",
    CR:"Costa Rica",   HR:"Croatia",      CU:"Cuba",         CY:"Cyprus",
    CZ:"Czech Rep.",   DK:"Denmark",      DJ:"Djibouti",     DO:"Dominican Rep.",
    EC:"Ecuador",      EG:"Egypt",        SV:"El Salvador",  GQ:"Eq. Guinea",
    ER:"Eritrea",      EE:"Estonia",      SZ:"Eswatini",     ET:"Ethiopia",
    FJ:"Fiji",         FI:"Finland",      FR:"France",       GA:"Gabon",
    GM:"Gambia",       GE:"Georgia",      DE:"Germany",      GH:"Ghana",
    GR:"Greece",       GT:"Guatemala",    GN:"Guinea",       GW:"Guinea-Bissau",
    GY:"Guyana",       HT:"Haiti",        HN:"Honduras",     HU:"Hungary",
    IS:"Iceland",      IN:"India",        ID:"Indonesia",    IR:"Iran",
    IQ:"Iraq",         IE:"Ireland",      IL:"Israel",       IT:"Italy",
    JM:"Jamaica",      JP:"Japan",        JO:"Jordan",       KZ:"Kazakhstan",
    KE:"Kenya",        KP:"North Korea",  KR:"South Korea",  KW:"Kuwait",
    KG:"Kyrgyzstan",   LA:"Laos",         LV:"Latvia",       LB:"Lebanon",
    LS:"Lesotho",      LR:"Liberia",      LY:"Libya",        LI:"Liechtenstein",
    LT:"Lithuania",    LU:"Luxembourg",   MG:"Madagascar",   MW:"Malawi",
    MY:"Malaysia",     MV:"Maldives",     ML:"Mali",         MT:"Malta",
    MR:"Mauritania",   MU:"Mauritius",    MX:"Mexico",       MD:"Moldova",
    MC:"Monaco",       MN:"Mongolia",     ME:"Montenegro",   MA:"Morocco",
    MZ:"Mozambique",   MM:"Myanmar",      NA:"Namibia",      NP:"Nepal",
    NL:"Netherlands",  NZ:"New Zealand",  NI:"Nicaragua",    NE:"Niger",
    NG:"Nigeria",      MK:"North Macedonia", NO:"Norway",    OM:"Oman",
    PK:"Pakistan",     PA:"Panama",       PG:"Papua N.G.",   PY:"Paraguay",
    PE:"Peru",         PH:"Philippines",  PL:"Poland",       PT:"Portugal",
    QA:"Qatar",        RO:"Romania",      RU:"Russia",       RW:"Rwanda",
    SA:"Saudi Arabia", SN:"Senegal",      RS:"Serbia",       SL:"Sierra Leone",
    SG:"Singapore",    SK:"Slovakia",     SI:"Slovenia",     SO:"Somalia",
    ZA:"South Africa", SS:"South Sudan",  ES:"Spain",        LK:"Sri Lanka",
    SD:"Sudan",        SR:"Suriname",     SE:"Sweden",       CH:"Switzerland",
    SY:"Syria",        TW:"Taiwan",       TJ:"Tajikistan",   TZ:"Tanzania",
    TH:"Thailand",     TL:"Timor-Leste",  TG:"Togo",         TT:"Trinidad",
    TN:"Tunisia",      TR:"Turkey",       TM:"Turkmenistan", UG:"Uganda",
    UA:"Ukraine",      AE:"UAE",          GB:"United Kingdom", US:"United States",
    UY:"Uruguay",      UZ:"Uzbekistan",   VE:"Venezuela",    VN:"Vietnam",
    YE:"Yemen",        ZM:"Zambia",       ZW:"Zimbabwe"
};

export const countryName = (code) => COUNTRY_NAMES[code.toUpperCase()] || code;

export const codeToFlag = (code) => {
    if (!code) return '';
    return code.toUpperCase().split('').map(
        c => String.fromCodePoint(0x1F1E0 - 65 + c.charCodeAt(0))
    ).join('');
};

const CountryManager = ({ countries, showMessage, loadData }) => {
    const [countryInput, setCountryInput] = useState('');

    const blockCountry = async () => {
        const code = countryInput.trim().toUpperCase();
        if (!code) { showMessage("Please enter a country code.", "error"); return; }
        if (!/^[A-Za-z]{2}$/.test(code)) { showMessage(`"${code}" is not a valid 2-letter ISO country code.`, "error"); return; }

        try {
            const response = await api.post('/waf/country/block', { country_code: code });
            if (response.data.status === "success") {
                showMessage(`✅ ${code} (${countryName(code)}) blocked.`, "success");
                setCountryInput('');
                loadData();
            } else {
                showMessage(`❌ Failed to block ${code}: ${response.data.message}`, "error");
            }
        } catch (error) {
            showMessage(`❌ Error: ${error.message}`, "error");
        }
    };

    const unblockCountry = async (code) => {
        try {
            const response = await api.post('/waf/country/unblock', { country_code: code });
            if (response.data.status === "success") {
                showMessage(`✅ ${code} (${countryName(code)}) unblocked.`, "success");
                loadData();
            } else {
                showMessage(`❌ Failed to unblock ${code}: ${response.data.message}`, "error");
            }
        } catch (error) {
            showMessage(`❌ Error: ${error.message}`, "error");
        }
    };

    return (
        <>
            <h2>🌍 Country Management</h2>

            <div className="country-form">
                <input
                    type="text"
                    value={countryInput}
                    onChange={(e) => setCountryInput(e.target.value)}
                    placeholder="Enter ISO country code (e.g. CN, RU, KP)"
                    maxLength="2"
                />
                <button onClick={blockCountry}>Block Country</button>
            </div>

            <table id="countryTable">
                <thead>
                    <tr>
                        <th>Country Code</th>
                        <th>Country Name</th>
                        <th>Status</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody>
                    {(!countries || countries.length === 0) ? (
                        <tr><td colSpan="4" className="empty-row">No blocked countries</td></tr>
                    ) : (
                        countries.map(code => (
                            <tr key={code}>
                                <td><span className="country-flag">{codeToFlag(code)}</span> {code}</td>
                                <td>{countryName(code)}</td>
                                <td><span className="status-badge country-blocked">Blocked</span></td>
                                <td><button className="unblock-country-btn" onClick={() => unblockCountry(code)}>Unblock</button></td>
                            </tr>
                        ))
                    )}
                </tbody>
            </table>
        </>
    );
};

export default CountryManager;
