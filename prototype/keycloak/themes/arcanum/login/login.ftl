<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<#import "social-providers.ftl" as identityProviders>
<#import "divider.ftl" as divider>
<#import "passkeys.ftl" as passkeys>
<#assign hasSocial = realm.password && social.providers?? && social.providers?has_content>
<#assign emailCode = (properties.emailCodeEnabled!"false") == "true">
<@layout.registrationLayout displayMessage=!messagesPerField.existsError('username','password') displayInfo=realm.password && realm.registrationAllowed && !registrationDisabled??; section>
<!-- template: login.ftl (arcanum) -->

    <#if section = "header">
        ${msg("loginAccountTitle")}
    <#elseif section = "form">
        <p class="arc-lede">${msg("loginLede")}</p>

        <#-- 1. Identity providers first, as in the design. The "socialProviders" section stays empty. -->
        <#if hasSocial>
            <div id="kc-social-providers" class="arc-social">
                <#list social.providers as p>
                    <a data-once-link data-disabled-class="${properties.kcFormSocialAccountListButtonDisabledClass!}" id="social-${p.alias}"
                       class="pf-v5-c-button pf-m-primary pf-m-block arc-social-button" href="${p.loginUrl}">
                        ${msg("signInWithProvider", p.displayName!)}
                    </a>
                </#list>
                <p class="arc-hint">${msg("loginSocialHint")}</p>
            </div>
        </#if>

        <#-- 2. Username and password. -->
        <#if realm.password>
            <#if hasSocial><@divider.or text=msg("loginOrCredentials") /></#if>
            <div id="kc-form">
              <div id="kc-form-wrapper">
                <form id="kc-form-login" class="${properties.kcFormClass!}" onsubmit="login.disabled = true; return true;" action="${url.loginAction}" method="post" novalidate="novalidate">
                    <#if !usernameHidden??>
                        <#assign label>
                            <#if !realm.loginWithEmailAllowed>${msg("username")}<#elseif !realm.registrationEmailAsUsername>${msg("usernameOrEmail")}<#else>${msg("email")}</#if>
                        </#assign>
                        <@field.input name="username" label=label error=messagesPerField.getFirstError('username','password')
                            autofocus=!hasSocial autocomplete="${(enableWebAuthnConditionalUI?has_content)?then('username webauthn', 'username')}" value=login.username!'' />
                    </#if>
                    <@field.password name="password" label=msg("password") error="" forgotPassword=realm.resetPasswordAllowed autofocus=usernameHidden?? autocomplete="current-password">
                        <#if realm.rememberMe && !usernameHidden??>
                            <@field.checkbox name="rememberMe" label=msg("rememberMe") value=login.rememberMe?? />
                        </#if>
                    </@field.password>

                    <input type="hidden" id="id-hidden-input" name="credentialId" <#if auth.selectedCredential?has_content>value="${auth.selectedCredential}"</#if>/>
                    <@buttons.loginButton />
                </form>
              </div>
            </div>
        </#if>

        <#-- 3. Passkey. Shown when the realm offers a passwordless WebAuthn authenticator. -->
        <@passkeys.conditionalUIData />

        <#-- 4. Sign-in by e-mail code. Hidden: no Keycloak authenticator handles it (decision 21). -->
        <#if emailCode>
            <@divider.or text=msg("loginOrEmailCode") />
            <form id="kc-email-code-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post" novalidate="novalidate">
                <@field.input name="emailCode" label=msg("email") autocomplete="email" />
                <@buttons.button id="kc-email-code-send" name="sendEmailCode" label="loginEmailCodeSend" type="secondary" />
                <p class="arc-hint">${msg("loginEmailCodeHint")}</p>
            </form>
        </#if>
    <#elseif section = "socialProviders">
        <#-- Rendered inside "form" above. -->
    <#elseif section = "info">
        <#if realm.password && realm.registrationAllowed && !registrationDisabled??>
            <div id="kc-registration-container">
                <div id="kc-registration">
                    <span>${msg("noAccount")} <a href="${url.registrationUrl}">${msg("doRegister")}</a></span>
                </div>
            </div>
        </#if>
    </#if>

</@layout.registrationLayout>
