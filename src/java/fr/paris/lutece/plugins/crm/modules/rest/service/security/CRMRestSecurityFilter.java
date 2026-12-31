/*
 * Copyright (c) 2002-2026, Mairie de Paris
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *  1. Redistributions of source code must retain the above copyright notice
 *     and the following disclaimer.
 *
 *  2. Redistributions in binary form must reproduce the above copyright notice
 *     and the following disclaimer in the documentation and/or other materials
 *     provided with the distribution.
 *
 *  3. Neither the name of 'Mairie de Paris' nor 'Lutece' nor the names of its
 *     contributors may be used to endorse or promote products derived from
 *     this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * License 1.0
 */
package fr.paris.lutece.plugins.crm.modules.rest.service.security;

import java.io.IOException;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;

import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletContext;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletResponse;

import org.apache.commons.lang3.StringUtils;

import fr.paris.lutece.portal.service.util.AppLogService;
import fr.paris.lutece.portal.service.util.AppPropertiesService;
import fr.paris.lutece.util.signrequest.servlet.HeaderHashRequestFilter;

/**
 * Header hash request filter securing the CRM REST API.
 * <p>
 * The private key shared with the clients is read from the property {@value #PROPERTY_PRIVATE_KEY} (to be defined in
 * <code>WEB-INF/conf/override/plugins/crm-rest.properties</code>) and no longer from the plugin descriptor. For backward compatibility, a
 * <code>privateKey</code> init parameter of the filter is still used when the property is not defined.
 * </p>
 * <p>
 * The key is mandatory : if no key is configured, or if the key is still the former default value, the initialization of the filter
 * fails, which stops the start of the application. As a safeguard, the filter also rejects every request (HTTP 401) while no valid key
 * is configured, so that the API is never reachable with a publicly known key.
 * </p>
 */
public class CRMRestSecurityFilter extends HeaderHashRequestFilter
{
    /** Property holding the private key */
    public static final String PROPERTY_PRIVATE_KEY = "crm-rest.security.privateKey";

    private static final String PARAMETER_PRIVATE_KEY = "privateKey";
    private static final String FORMER_DEFAULT_PRIVATE_KEY = "change me";

    private boolean _bPrivateKeyConfigured;

    /**
     * {@inheritDoc}
     */
    @Override
    public void init( FilterConfig filterConfig ) throws ServletException
    {
        String strPrivateKey = AppPropertiesService.getProperty( PROPERTY_PRIVATE_KEY );

        if ( StringUtils.isBlank( strPrivateKey ) )
        {
            strPrivateKey = filterConfig.getInitParameter( PARAMETER_PRIVATE_KEY );
        }

        _bPrivateKeyConfigured = StringUtils.isNotBlank( strPrivateKey ) && !FORMER_DEFAULT_PRIVATE_KEY.equalsIgnoreCase( strPrivateKey.trim( ) );

        if ( !_bPrivateKeyConfigured )
        {
            String strMessage = "CRM REST security : no private key configured. Set the property " + PROPERTY_PRIVATE_KEY
                    + " in WEB-INF/conf/override/plugins/crm-rest.properties.";
            AppLogService.error( strMessage );

            throw new ServletException( strMessage );
        }

        super.init( new PrivateKeyFilterConfig( filterConfig, strPrivateKey ) );
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void doFilter( ServletRequest request, ServletResponse response, FilterChain chain ) throws IOException, ServletException
    {
        if ( !_bPrivateKeyConfigured )
        {
            ( (HttpServletResponse) response ).setStatus( HttpServletResponse.SC_UNAUTHORIZED );

            return;
        }

        super.doFilter( request, response, chain );
    }

    /**
     * Filter configuration exposing the resolved private key as the <code>privateKey</code> init parameter
     */
    private static final class PrivateKeyFilterConfig implements FilterConfig
    {
        private final FilterConfig _filterConfig;
        private final String _strPrivateKey;

        /**
         * Constructor
         *
         * @param filterConfig
         *            the original filter configuration
         * @param strPrivateKey
         *            the resolved private key
         */
        PrivateKeyFilterConfig( FilterConfig filterConfig, String strPrivateKey )
        {
            _filterConfig = filterConfig;
            _strPrivateKey = strPrivateKey;
        }

        @Override
        public String getFilterName( )
        {
            return _filterConfig.getFilterName( );
        }

        @Override
        public ServletContext getServletContext( )
        {
            return _filterConfig.getServletContext( );
        }

        @Override
        public String getInitParameter( String strName )
        {
            if ( PARAMETER_PRIVATE_KEY.equals( strName ) )
            {
                return _strPrivateKey;
            }

            return _filterConfig.getInitParameter( strName );
        }

        @Override
        public Enumeration<String> getInitParameterNames( )
        {
            Set<String> setNames = new HashSet<>( Collections.list( _filterConfig.getInitParameterNames( ) ) );
            setNames.add( PARAMETER_PRIVATE_KEY );

            return Collections.enumeration( setNames );
        }
    }
}
