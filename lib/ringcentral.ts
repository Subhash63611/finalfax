import { SDK } from '@ringcentral/sdk';

export type RingCentralAccount = 'lhc' | 'beth_israel' | 'okc';

// Cache access token per account to avoid JWT exchange on every request (reduces 429 rate limits)
const TOKEN_CACHE: Partial<Record<RingCentralAccount, { accessToken: string; refreshToken?: string; expiresAt: number }>> = {};
const TOKEN_REFRESH_BUFFER_MS = 60 * 1000; // Refresh 1 minute before expiry

function clearTokenCache(account: RingCentralAccount): void {
  delete TOKEN_CACHE[account];
}

interface RingCentralConfig {
  clientId: string;
  clientSecret: string;
  server: string;
  accessToken?: string;
  refreshToken?: string;
  jwtToken?: string; // JWT token to exchange for access token
}

function envPrefixForAccount(account: RingCentralAccount): string {
  switch (account) {
    case 'lhc': return 'RINGCENTRAL_LHC_';
    case 'okc': return 'RINGCENTRAL_OK_';
    default:    return 'RINGCENTRAL_BI_';
  }
}

function getConfigForAccount(account: RingCentralAccount): RingCentralConfig {
  const prefix = envPrefixForAccount(account);
  const rawJwt = process.env[`${prefix}JWT_TOKEN`] || '';
  const cleanedJwt = rawJwt.trim().replace(/^["']|["']$/g, '');
  const rawAccess = process.env[`${prefix}ACCESS_TOKEN`] || '';
  const cleanedAccess = rawAccess.trim().replace(/^["']|["']$/g, '');
  return {
    clientId: process.env[`${prefix}CLIENT_ID`] || '',
    clientSecret: process.env[`${prefix}CLIENT_SECRET`] || '',
    server: process.env[`${prefix}SERVER`] || 'https://platform.ringcentral.com',
    accessToken: cleanedAccess || undefined,
    refreshToken: process.env[`${prefix}REFRESH_TOKEN`]?.trim() || undefined,
    jwtToken: cleanedJwt || undefined,
  };
}

interface FaxMessage {
  id: string;
  uri: string;
  messageId: string;
  from: {
    phoneNumber: string;
    name?: string;
  };
  to: Array<{
    phoneNumber: string;
    name?: string;
  }>;
  direction: 'Inbound' | 'Outbound';
  type: string;
  creationTime: string;
  readStatus: string;
  priority: string;
  attachments?: Array<{
    id: string;
    uri: string;
    type: string;
    contentType: string;
    vmDuration?: number;
  }>;
  availability: string;
  subject?: string;
  messageStatus: string;
  faxResolution?: string;
  pageCount?: number;
  coverPageText?: string;
}

class RingCentralService {
  private sdk: SDK;
  private platform: any;
  private config: RingCentralConfig;
  private account: RingCentralAccount;

  constructor(account: RingCentralAccount = 'beth_israel') {
    this.account = account;
    this.config = getConfigForAccount(account);

    this.sdk = new SDK({
      clientId: this.config.clientId,
      clientSecret: this.config.clientSecret,
      server: this.config.server,
    });

    this.platform = this.sdk.platform();
  }

  private async exchangeJwtForAccessToken(jwtToken: string, retryCount = 0): Promise<{ access_token: string; refresh_token?: string; expires_in: number }> {
    const tokenUrl = `${this.config.server}/restapi/oauth/token`;
    const body = new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: jwtToken,
    });
    const authHeader = 'Basic ' + Buffer.from(`${this.config.clientId}:${this.config.clientSecret}`).toString('base64');

    const response = await fetch(tokenUrl, {
      method: 'POST',
      headers: {
        'Authorization': authHeader,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: body.toString(),
    });

    if (response.status === 429 && retryCount < 2) {
      const waitMs = (retryCount + 1) * 2000; // 2s, then 4s
      console.log(`[${this.account}] Rate limited (429), waiting ${waitMs / 1000}s before retry...`);
      await new Promise((r) => setTimeout(r, waitMs));
      return this.exchangeJwtForAccessToken(jwtToken, retryCount + 1);
    }

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`Failed to exchange JWT for access token: ${response.status} ${response.statusText} - ${errorText}`);
    }

    const data = await response.json();
    return data;
  }

  async authenticate(): Promise<void> {
    try {
      // 1. Use cached token if still valid (avoid JWT exchange on every request)
      const cached = TOKEN_CACHE[this.account];
      if (cached && cached.expiresAt > Date.now() + TOKEN_REFRESH_BUFFER_MS) {
        this.config.accessToken = cached.accessToken;
        if (cached.refreshToken) this.config.refreshToken = cached.refreshToken;
        return;
      }

      // 2. Exchange JWT for access token (only when cache miss or expired)
      if (this.config.jwtToken) {
        console.log(`[${this.account}] Exchanging JWT for access token...`);
        const tokenData = await this.exchangeJwtForAccessToken(this.config.jwtToken);
        this.config.accessToken = tokenData.access_token;
        if (tokenData.refresh_token) {
          this.config.refreshToken = tokenData.refresh_token;
        }
        const expiresInMs = (tokenData.expires_in - 60) * 1000; // refresh 1 min early
        TOKEN_CACHE[this.account] = {
          accessToken: tokenData.access_token,
          refreshToken: tokenData.refresh_token,
          expiresAt: Date.now() + expiresInMs,
        };
        console.log(`[${this.account}] Token cached (valid ~${Math.round(tokenData.expires_in / 60)} min)`);
        return;
      }

      // 3. If access token is provided directly (and no JWT), use it
      if (this.config.accessToken) {
        return;
      }

      // 4. Try to refresh if we have a refresh token
      if (this.config.refreshToken) {
        await this.platform.refresh();
        return;
      }

      const prefix = envPrefixForAccount(this.account);
      throw new Error(`No access token or JWT for ${this.account}. Set ${prefix}JWT_TOKEN (or ${prefix}ACCESS_TOKEN) in .env.local.`);
    } catch (error: any) {
      console.error('RingCentral authentication failed:', error);
      const errorMessage = error?.message || 'Unknown error';
      throw new Error(`Failed to authenticate with RingCentral: ${errorMessage}`);
    }
  }

  private async makeApiCall(endpoint: string, options: RequestInit = {}): Promise<Response> {
    if (!this.config.accessToken) {
      throw new Error('Access token is required');
    }

    // Ensure token is trimmed (remove any accidental whitespace)
    const token = this.config.accessToken.trim();

    const url = `${this.config.server}${endpoint}`;
    const headers = {
      'Authorization': `Bearer ${token}`,
      'Content-Type': 'application/json',
      ...options.headers as Record<string, string>,
    };

    return fetch(url, {
      ...options,
      headers,
    });
  }

  async getFaxesByDateRange(
    startDate: Date,
    endDate: Date,
    options?: { phoneNumber?: string; direction?: 'Inbound' | 'Outbound' }
  ): Promise<FaxMessage[]> {
    try {
      if (!this.config.accessToken) {
        throw new Error(`RingCentral access token is required for account "${this.account}". Check ${envPrefixForAccount(this.account)}JWT_TOKEN in .env.local.`);
      }

      const startTime = startDate.toISOString();
      const endTime = endDate.toISOString();

      // Build query parameters
      const params = new URLSearchParams({
        messageType: 'Fax',
        dateFrom: startTime,
        dateTo: endTime,
        perPage: '1000',
      });

      // Optional server-side filters
      if (options?.phoneNumber) {
        params.append('phoneNumber', options.phoneNumber);
      }
      if (options?.direction) {
        params.append('direction', options.direction);
      }

      // Fetch fax messages using direct API call
      const response = await this.makeApiCall(
        `/restapi/v1.0/account/~/extension/~/message-store?${params.toString()}`
      );

      if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`RingCentral API error: ${response.status} ${response.statusText} - ${errorText}`);
      }

      const data = await response.json();
      const faxMessages: FaxMessage[] = data.records || [];

      // Filter only fax messages and enrich with attachment details
      const enrichedFaxes = await Promise.all(
        faxMessages.map(async (fax) => {
          if (fax.attachments && fax.attachments.length > 0) {
            // Get attachment details
            const attachmentDetails = await Promise.all(
              fax.attachments.map(async (attachment) => {
                try {
                  // Extract the path from the full URI
                  // Handle both full URLs and relative paths
                  let attachmentPath: string;
                  if (attachment.uri.startsWith('http://') || attachment.uri.startsWith('https://')) {
                    // Full URL - extract the path
                    const url = new URL(attachment.uri);
                    attachmentPath = url.pathname + url.search;
                  } else {
                    // Already a path
                    attachmentPath = attachment.uri;
                  }
                  
                  const attachmentResponse = await this.makeApiCall(attachmentPath);
                  const attachmentData = await attachmentResponse.json();
                  return {
                    ...attachment,
                    ...attachmentData,
                  };
                } catch (error) {
                  console.error(`Failed to fetch attachment ${attachment.id}:`, error);
                  return attachment;
                }
              })
            );
            return { ...fax, attachments: attachmentDetails };
          }
          return fax;
        })
      );

      return enrichedFaxes;
    } catch (error) {
      console.error('Error fetching faxes:', error);
      throw error;
    }
  }

  async getFaxes(
    daysBack: number = 2,
    options?: { phoneNumber?: string; direction?: 'Inbound' | 'Outbound' }
  ): Promise<FaxMessage[]> {
    // Calculate date range
    const endDate = new Date();
    const startDate = new Date();
    startDate.setDate(startDate.getDate() - daysBack);
    
    return this.getFaxesByDateRange(startDate, endDate, options);
  }

  async getFaxById(faxUri: string): Promise<FaxMessage> {
    try {
      // Ensure we're authenticated (this will exchange JWT if needed)
      await this.authenticate();
      
      if (!this.config.accessToken) {
        throw new Error(`RingCentral access token is required for account "${this.account}". Check ${envPrefixForAccount(this.account)}JWT_TOKEN in .env.local.`);
      }

      // Extract the path from the full URI
      let faxPath: string;
      if (faxUri.startsWith('http://') || faxUri.startsWith('https://')) {
        const url = new URL(faxUri);
        faxPath = url.pathname + url.search;
      } else {
        faxPath = faxUri;
      }

      const response = await this.makeApiCall(faxPath);

      if (!response.ok) {
        const errorText = await response.text();
        
        // If we get 401, clear cache and re-authenticate, then retry once
        if (response.status === 401 && this.config.jwtToken) {
          console.log('Token expired, re-exchanging JWT token...');
          clearTokenCache(this.account);
          const tokenData = await this.exchangeJwtForAccessToken(this.config.jwtToken);
          this.config.accessToken = tokenData.access_token;
          if (tokenData.refresh_token) {
            this.config.refreshToken = tokenData.refresh_token;
          }
          const expiresInMs = (tokenData.expires_in - 60) * 1000;
          TOKEN_CACHE[this.account] = {
            accessToken: tokenData.access_token,
            refreshToken: tokenData.refresh_token,
            expiresAt: Date.now() + expiresInMs,
          };
          // Retry the request with new token
          const retryResponse = await this.makeApiCall(faxPath);
          if (!retryResponse.ok) {
            const retryErrorText = await retryResponse.text();
            throw new Error(`RingCentral API error: ${retryResponse.status} ${retryResponse.statusText} - ${retryErrorText}`);
          }
          const faxData = await retryResponse.json();
          return faxData;
        }
        
        throw new Error(`RingCentral API error: ${response.status} ${response.statusText} - ${errorText}`);
      }

      const faxData = await response.json();
      return faxData;
    } catch (error) {
      console.error('Error fetching fax by ID:', error);
      throw error;
    }
  }

  private async sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  async downloadFaxDocument(attachmentUri: string, retries: number = 3): Promise<Buffer> {
    try {
      if (!this.config.accessToken) {
        throw new Error(`RingCentral access token is required for account "${this.account}". Check ${envPrefixForAccount(this.account)}JWT_TOKEN in .env.local.`);
      }

      // Extract the path from the full URI
      // Handle both full URLs and relative paths
      let documentPath: string;
      if (attachmentUri.startsWith('http://') || attachmentUri.startsWith('https://')) {
        // Full URL - extract the path
        const url = new URL(attachmentUri);
        documentPath = url.pathname + url.search;
      } else {
        // Already a path
        documentPath = attachmentUri;
      }
      
      for (let attempt = 0; attempt < retries; attempt++) {
        const response = await this.makeApiCall(documentPath);

        if (response.ok) {
          const arrayBuffer = await response.arrayBuffer();
          return Buffer.from(arrayBuffer);
        }

        // Handle rate limiting (429)
        if (response.status === 429) {
          const retryAfter = response.headers.get('Retry-After');
          const waitTime = retryAfter 
            ? parseInt(retryAfter, 10) * 1000 
            : Math.pow(2, attempt) * 1000; // Exponential backoff: 1s, 2s, 4s
          
          if (attempt < retries - 1) {
            console.log(`Rate limited (429). Waiting ${waitTime}ms before retry ${attempt + 1}/${retries}...`);
            await this.sleep(waitTime);
            continue;
          } else {
            throw new Error(`Failed to download document: 429 Too Many Requests (exceeded ${retries} retries)`);
          }
        }

        // For other errors, throw immediately
        if (!response.ok) {
          const errorText = await response.text().catch(() => '');
          throw new Error(`Failed to download document: ${response.status} ${response.statusText}${errorText ? ' - ' + errorText : ''}`);
        }
      }

      throw new Error('Failed to download document after retries');
    } catch (error) {
      console.error('Error downloading fax document:', error);
      throw error;
    }
  }

  async updateReadStatus(faxUri: string, readStatus: 'Read' | 'Unread' = 'Read', retryCount = 0): Promise<void> {
    const maxRetries = 3;
    try {
      await this.authenticate();

      if (!this.config.accessToken) {
        throw new Error(`RingCentral access token is required for account "${this.account}". Check ${envPrefixForAccount(this.account)}JWT_TOKEN in .env.local.`);
      }

      let faxPath: string;
      if (faxUri.startsWith('http://') || faxUri.startsWith('https://')) {
        const url = new URL(faxUri);
        faxPath = url.pathname + url.search;
      } else {
        faxPath = faxUri;
      }

      const doPut = () =>
        this.makeApiCall(faxPath, {
          method: 'PUT',
          body: JSON.stringify({ readStatus }),
        });

      let response = await doPut();

      if (response.status === 429 && retryCount < maxRetries) {
        const retryAfter = response.headers.get('Retry-After');
        const waitSec = retryAfter ? parseInt(retryAfter, 10) : 5 + retryCount * 2;
        const waitMs = Math.min(waitSec * 1000, 30 * 1000);
        console.log(`[${this.account}] Rate limited (429), waiting ${waitSec}s before retry ${retryCount + 1}/${maxRetries}...`);
        await new Promise((r) => setTimeout(r, waitMs));
        return this.updateReadStatus(faxUri, readStatus, retryCount + 1);
      }

      if (!response.ok) {
        const errorText = await response.text();

        if (response.status === 401 && this.config.jwtToken) {
          clearTokenCache(this.account);
          const tokenData = await this.exchangeJwtForAccessToken(this.config.jwtToken);
          this.config.accessToken = tokenData.access_token;
          if (tokenData.refresh_token) this.config.refreshToken = tokenData.refresh_token;
          const expiresInMs = (tokenData.expires_in - 60) * 1000;
          TOKEN_CACHE[this.account] = {
            accessToken: tokenData.access_token,
            refreshToken: tokenData.refresh_token,
            expiresAt: Date.now() + expiresInMs,
          };
          response = await doPut();
          if (!response.ok) {
            const retryErrorText = await response.text();
            throw new Error(`RingCentral API error: ${response.status} ${response.statusText} - ${retryErrorText}`);
          }
          return;
        }

        throw new Error(`RingCentral API error: ${response.status} ${response.statusText} - ${errorText}`);
      }
    } catch (error) {
      console.error('Error updating read status:', error);
      throw error;
    }
  }
}

export default RingCentralService;
export type { FaxMessage };

